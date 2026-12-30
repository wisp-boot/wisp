// SPDX-License-Identifier: GPL-2.0-only

package main

// Assembling the manifest for a kernel from the declared configuration:
//
//	/etc/wisp/wisp.conf        the runtime configuration; the builder completes it
//	                           (luks.uuid and luks.name from /etc/crypttab) and places the
//	                           completed copy in the initramfs, where it is measured
//	/etc/wisp/modules          module names and +dir:/-dir: selectors; a built-in list otherwise
//	/etc/wisp/lvm.tab          a hand-maintained volume table; otherwise recorded from the running system
//	/usr/lib/wisp/key/<name>   a key provider named by key=, with /etc/wisp/key/<name>/ as its configuration
//
// Everything the builder writes goes to a stage directory first; the manifest
// references those files, so `wisp manifest --stage` hands a verifier exactly
// the inputs it needs to rebuild the same bytes.

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"wisp/internal/initrd"
	"wisp/internal/kmod"
	"wisp/internal/luks"
	"wisp/internal/luksmeta"
	"wisp/internal/lukstab"
)

const (
	confDir      = "/etc/wisp"
	initBinary   = "/usr/lib/wisp/wisp-init"
	providerRoot = "/usr/lib/wisp/key"
	modulesRoot  = "/lib/modules"
)

// providerName is what wisp-init accepts as a provider name (cmd/wisp-init/key.go);
// checked here too, so that a bad name fails the build and not the boot.
var providerName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// providerFiles returns the [files] entries of a key provider: the executable
// <binRoot>/<key> and every file under <confRoot>/<key>/, sorted. The archive
// paths are the installed ones whatever roots the sources come from. The
// built-in key sources have no files. Symbolic links in the configuration
// directory are followed, as for every [files] source.
func providerFiles(key, binRoot, confRoot string) ([]initrd.FileSpec, error) {
	switch key {
	case "none", "passphrase", "credential":
		return nil, nil
	}
	if !providerName.MatchString(key) {
		return nil, fmt.Errorf("key=%q is not a valid provider name (a lower-case letter, then up to 31 of a-z 0-9 _ -)", key)
	}
	bin := filepath.Join(binRoot, key)
	fi, err := os.Stat(bin)
	if err != nil {
		return nil, fmt.Errorf("key=%s: provider %s is not installed", key, bin)
	}
	if !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return nil, fmt.Errorf("key=%s: provider %s is not an executable file", key, bin)
	}
	out := []initrd.FileSpec{{Archive: filepath.Join(providerRoot, key), Source: bin}}
	cdir := filepath.Join(confRoot, key)
	if fi, err := os.Stat(cdir); err != nil || !fi.IsDir() {
		return out, nil // the configuration directory is optional
	}
	var files []string
	err = filepath.WalkDir(cdir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("key=%s: %w", key, err)
	}
	sort.Strings(files)
	for _, p := range files {
		rel, _ := filepath.Rel(confRoot, p)
		out = append(out, initrd.FileSpec{Archive: filepath.Join(confDir, "key", rel), Source: p})
	}
	return out, nil
}

// defaultModules is the selection used when /etc/wisp/modules does not exist,
// in the spirit of initramfs-tools' "most": every module of the kernel except
// the subtrees that cannot matter before the root file system is mounted.
// GPU drivers stay out, as in Ubuntu's and Debian's own initramfs: before
// the root file system is mounted the console runs on the frame buffer the
// firmware leaves behind, driven by the built-in simpledrm (Ubuntu) or efifb
// (Debian), and the real GPU driver comes with the system. Watchdog drivers and the old frame buffer
// drivers (video/fbdev) stay out as well: Ubuntu's kernel package and udev
// blacklist them, the first because only a watchdog daemon should start a
// hardware watchdog, the second because such a driver can take the graphics
// device from the DRM driver; before the root is mounted neither is of use.
// VFIO stays out too: it hands devices to virtual machines, and its variant
// drivers depend on the drivers of the devices they hand over (xe-vfio-pci
// on the xe GPU driver, mlx5-vfio-pci on mlx5_core).
// Firmware files for the selected modules are still placed (see the firmware key). The coldplug loads
// only what matches present hardware, so the breadth costs archive size and
// early-boot memory, not boot time. Exclusions shape the top-level set only;
// a dependency inside an excluded subtree is still pulled when a selected
// module needs it, and then loads only with that module (initrd.Resolve).
// Nothing is auto-detected from the running machine.
var defaultModules = []string{
	"dm_mod",
	"dm_crypt",
	"+dir:kernel",
	"-dir:kernel/net",
	"-dir:kernel/drivers/net",
	"-dir:kernel/sound",
	"-dir:kernel/drivers/gpu",
	"-dir:kernel/drivers/video/fbdev",
	"-dir:kernel/drivers/watchdog",
	"-dir:kernel/drivers/vfio",
	"-dir:kernel/drivers/media",
	"-dir:kernel/drivers/staging",
	"-dir:kernel/drivers/infiniband",
	"-dir:kernel/drivers/bluetooth",
	"-dir:kernel/drivers/iio",
	"-dir:kernel/drivers/hwmon",
	"-dir:kernel/drivers/accel",
	"-dir:kernel/drivers/crypto",
	"-dir:kernel/drivers/usb/atm",
	"-dir:kernel/drivers/usb/serial",
	"-dir:kernel/drivers/usb/misc",
	"-dir:kernel/kernel",
	"-dir:kernel/zfs",
}

// unknownRootLoad is the root's part of the boot list when the builder cannot
// tell the root's type (configuredRootFS): the drivers of every type
// wisp-init mounts, so that the one the root has is there.
var unknownRootLoad = []string{"fs-ext4", "fs-xfs", "fs-btrfs"}

type buildOpts struct {
	kernel   string
	output   string
	compress string
	manifest string
	stage    string
	verbose  bool
}

func parseBuildFlags(name string, args []string, o *buildOpts) (*flag.FlagSet, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&o.kernel, "k", "", "kernel version (default: the running kernel)")
	fs.StringVar(&o.output, "o", "", "output file (default: /boot/initrd.img-<version>)")
	fs.StringVar(&o.compress, "compress", "zstd", "none or zstd")
	fs.StringVar(&o.manifest, "manifest", "", "build from this manifest instead of assembling one")
	fs.StringVar(&o.stage, "stage", "", "keep the assembled manifest and generated files in this directory")
	fs.BoolVar(&o.verbose, "v", false, "list the modules that went in")
	if err := fs.Parse(args); err != nil {
		return fs, nil, err
	}
	if o.kernel == "" {
		o.kernel = runningKernel()
	}
	return fs, fs.Args(), nil
}

func cmdBuild(args []string) int {
	var o buildOpts
	if _, _, err := parseBuildFlags("build", args, &o); err != nil {
		return 1
	}
	if o.compress != "none" && o.compress != "zstd" {
		return die("build: --compress must be none or zstd")
	}
	if o.output == "" {
		o.output = "/boot/initrd.img-" + o.kernel
	}
	m, res, facts, err := construct(o)
	if err != nil {
		return die("%v", err)
	}
	for _, w := range omittedKeyslots(facts) {
		fmt.Fprintln(os.Stderr, "wisp: "+w)
	}
	blob := res.Cpio
	note := ""
	if o.compress == "zstd" {
		z, err := initrd.CompressZstd(blob)
		if err != nil {
			return die("build: zstd: %v", err)
		}
		note = fmt.Sprintf(", cpio %d bytes sha256=%s", len(blob), res.SHA256())
		blob = z
	}
	if len(res.Early) > 0 {
		// the early cpio with the CPU microcode precedes the (compressed) main archive
		note += fmt.Sprintf(", microcode %d bytes", len(res.Early))
		blob = append(append([]byte(nil), res.Early...), blob...)
	}
	tmp := o.output + ".new"
	if err := writeSynced(tmp, blob, 0o600); err != nil {
		os.Remove(tmp)
		return die("build: %v", err)
	}
	if err := os.Rename(tmp, o.output); err != nil {
		os.Remove(tmp)
		return die("build: %v", err)
	}
	if d, err := os.Open(filepath.Dir(o.output)); err == nil {
		d.Sync()
		d.Close()
	}
	sum := sha256.Sum256(blob)
	fmt.Fprintf(os.Stderr, "%s: %d bytes, kernel %s, %d module(s) + %d builtin, %d firmware entries (%d names absent), sha256=%s%s\n",
		o.output, len(blob), m.Kernel, len(res.Resolution.Order), len(res.Resolution.Builtin), res.FirmwareFiles, len(res.FirmwareMissing), hex.EncodeToString(sum[:]), note)
	if sk := res.Resolution.Skipped; len(sk) > 0 {
		fmt.Fprintf(os.Stderr, "wisp: %d module(s) left out, kernel %s cannot load them (a dependency is not in its module tree): %s\n",
			len(sk), m.Kernel, strings.Join(skippedList(sk), "; "))
	}
	if o.verbose {
		for _, rp := range res.Resolution.Order {
			fmt.Fprintln(os.Stderr, "  "+rp)
		}
		fmt.Fprintf(os.Stderr, "boot list (wisp-init loads these first, with their dependencies): %s\n", strings.Join(res.Resolution.Load, " "))
	}
	return 0
}

// writeSynced writes a file and flushes it to the disk before it is closed,
// so that the rename that puts it in place cannot, after a power loss, leave
// an empty or partly written initramfs under the final name (ext4 guards
// against that for a rename over a file, other file systems do not).
func writeSynced(path string, b []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdManifest(args []string) int {
	var o buildOpts
	if _, _, err := parseBuildFlags("manifest", args, &o); err != nil {
		return 1
	}
	m, _, cleanup, err := manifestFor(o)
	if err != nil {
		return die("manifest: %v", err)
	}
	defer cleanup()
	fmt.Print(m.String())
	return 0
}

// skippedList renders the directory-selected modules the resolution left out,
// each with what it lacks.
func skippedList(sk []initrd.Skipped) []string {
	out := make([]string, len(sk))
	for i, s := range sk {
		out[i] = fmt.Sprintf("%s (needs %s)", s.Path, strings.Join(s.Lacks, ", "))
	}
	return out
}

// cmdLuksTab prints the LUKS table for a device or a detached header file, as
// build places it at /etc/wisp/luks.tab: for hand-written manifests and for a
// verifier who wants to see what the init will act on.
func cmdLuksTab(args []string) int {
	if len(args) != 1 {
		return die("luks-tab: give the LUKS2 device or a detached header file")
	}
	tab, err := luksmeta.Read(args[0])
	if err != nil {
		return die("%v", err)
	}
	os.Stdout.Write(tab.Marshal())
	return 0
}

func cmdResolve(args []string) int {
	var o buildOpts
	_, rest, err := parseBuildFlags("resolve", args, &o)
	if err != nil {
		return 1
	}
	if len(rest) == 0 {
		return die("resolve: give module names and/or +dir:/-dir: selectors")
	}
	tree := kmod.Load(filepath.Join(modulesRoot, o.kernel))
	res, err := initrd.Resolve(rest, tree)
	if err != nil {
		return die("%v", err)
	}
	fmt.Printf("# resolved against %s: %d module(s), dependency-first\n", tree.Dir, len(res.Order))
	for _, rp := range res.Order {
		fmt.Println("  " + rp)
	}
	if len(res.Builtin) > 0 {
		fmt.Printf("# builtin (no file needed): %s\n", strings.Join(res.Builtin, ", "))
	}
	if len(res.Skipped) > 0 {
		fmt.Printf("# left out, a dependency is neither a module nor builtin: %d module(s)\n", len(res.Skipped))
		for _, s := range skippedList(res.Skipped) {
			fmt.Println("#   " + s)
		}
	}
	if len(res.Missing) > 0 {
		fmt.Printf("# MISSING: %s\n", strings.Join(res.Missing, ", "))
		return 1
	}
	return 0
}

// construct assembles the manifest for o and builds the archive in memory.
// It refuses what wisp-init could not boot (preflight.go). Nothing is written
// outside the stage directory, so "wisp check" builds through here too.
func construct(o buildOpts) (*initrd.Manifest, *initrd.Result, *bootFacts, error) {
	m, facts, cleanup, err := manifestFor(o)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("build: %v", err)
	}
	defer cleanup()
	res, err := initrd.Build(m, modulesRoot)
	if err != nil {
		return nil, nil, nil, err
	}
	if why := cannotBoot(m.Kernel, res, facts, o.compress); len(why) > 0 {
		return nil, nil, nil, fmt.Errorf("build: kernel %s could not boot from this initramfs: %s", m.Kernel, strings.Join(why, "; "))
	}
	return m, res, facts, nil
}

// bootFacts is what assemble learns about the machine that is not part of the
// manifest and that the rules in preflight.go need.
type bootFacts struct {
	key     string   // how the volume key is obtained: none, passphrase, credential or a provider's name
	rootFS  string   // the type wisp-init will mount the root as, "" when the builder cannot know it
	volumes bool     // a volume table is placed: the root is a logical volume
	ciphers []string // the encryption of the container's crypt segments, as dm-crypt takes it
	omitted []string // keyslots the LUKS table leaves out because wisp-init cannot decrypt them
}

// omittedKeyslots says, one line each, what the keyslots the LUKS table
// leaves out mean at boot.
func omittedKeyslots(f *bootFacts) []string {
	if f == nil {
		return nil
	}
	var out []string
	for _, o := range f.omitted {
		out = append(out, fmt.Sprintf("LUKS %s, which wisp-init cannot decrypt (aes-xts-plain64 only): it is left out, and its passphrase does not open the container at boot (cryptsetup luksAddKey --keyslot-cipher aes-xts-plain64 adds one that does)", o))
	}
	return out
}

// manifestFor returns the manifest to build from: the given one, or one
// assembled into a stage directory (a temporary one unless --stage). The
// facts are nil for a given manifest: it says nothing about the machine.
func manifestFor(o buildOpts) (*initrd.Manifest, *bootFacts, func(), error) {
	none := func() {}
	if o.manifest != "" {
		m, err := initrd.ParseManifest(o.manifest)
		return m, nil, none, err
	}
	stage := o.stage
	cleanup := none
	if stage == "" {
		d, err := os.MkdirTemp("", "wisp-stage.")
		if err != nil {
			return nil, nil, none, err
		}
		stage = d
		cleanup = func() { os.RemoveAll(d) }
	} else if err := os.MkdirAll(stage, 0o755); err != nil {
		return nil, nil, none, err
	}
	m, facts, err := assemble(o.kernel, stage)
	if err != nil {
		cleanup()
		return nil, nil, none, err
	}
	if err := os.WriteFile(filepath.Join(stage, "manifest"), []byte(m.String()), 0o644); err != nil {
		cleanup()
		return nil, nil, none, err
	}
	return m, facts, cleanup, nil
}

// assemble writes the generated files into stage and returns the manifest
// and what it learned about the machine on the way.
func assemble(kernel, stage string) (*initrd.Manifest, *bootFacts, error) {
	if fi, err := os.Stat(filepath.Join(modulesRoot, kernel)); err != nil || !fi.IsDir() {
		return nil, nil, fmt.Errorf("no module tree for kernel %s under %s", kernel, modulesRoot)
	}
	init := initBinary
	if v := os.Getenv("WISP_INIT"); v != "" {
		init = v
	}
	if _, err := os.Stat(init); err != nil {
		return nil, nil, fmt.Errorf("init binary %s: %w", init, err)
	}

	// 1. the runtime configuration, completed
	conf := map[string]string{}
	order := []string{}
	if b, err := os.ReadFile(filepath.Join(confDir, "wisp.conf")); err == nil {
		conf, order = parseConf(string(b))
	}
	set := func(k, v string) {
		if _, ok := conf[k]; !ok {
			order = append(order, k)
		}
		conf[k] = v
	}
	lay, err := inspectRoot()
	if err != nil {
		return nil, nil, err
	}
	key := conf["key"]
	if key == "" {
		if lay.crypt == nil {
			key = "none"
		} else {
			key = "passphrase"
		}
		set("key", key)
	}
	if key != "none" {
		if conf["luks.uuid"] == "" {
			entries, _ := readCrypttab("/etc/crypttab")
			u, err := rootContainer(key, entries, lay.crypt, luksUUIDOf)
			if err != nil {
				return nil, nil, err
			}
			set("luks.uuid", u)
		}
		if conf["luks.name"] == "" && lay.crypt != nil {
			set("luks.name", lay.crypt.name)
		}
	} else if lay.crypt != nil {
		return nil, nil, fmt.Errorf("key=none but the root file system is on dm-crypt (%s)", lay.crypt.name)
	}
	facts := &bootFacts{key: key}
	switch {
	case conf["root"] == "" && lay.device != "":
		set("root", lay.device)
		facts.rootFS = probedAs(lay.fstype) // the root the builder recorded is the one mounted now
	case conf["root"] != "":
		facts.rootFS = configuredRootFS(conf["root"], lay)
	}
	if t := conf["rootfstype"]; t != "" {
		facts.rootFS = t
	}
	// 1b. the console keymap: from wisp.conf (keymap = system | none | <layout>[:<variant>]),
	//     by default the layout in /etc/default/keyboard; one of the package's precompiled files
	keymapRec, keymapFile, err := resolveKeymap(conf["keymap"])
	if err != nil {
		return nil, nil, err
	}
	if keymapRec != "" {
		set("keymap", keymapRec)
	}
	var sb strings.Builder
	sb.WriteString("# generated by wisp build; measured as part of the initramfs\n")
	for _, k := range order {
		fmt.Fprintf(&sb, "%s = %s\n", k, conf[k])
	}
	if err := os.WriteFile(filepath.Join(stage, "wisp.conf"), []byte(sb.String()), 0o644); err != nil {
		return nil, nil, err
	}

	m := &initrd.Manifest{Kernel: kernel, Dir: stage}
	m.Files = append(m.Files,
		initrd.FileSpec{Archive: "/init", Source: init},
		initrd.FileSpec{Archive: "/etc/wisp/wisp.conf", Source: filepath.Join(stage, "wisp.conf")})
	if keymapFile != "" {
		m.Files = append(m.Files, initrd.FileSpec{Archive: "/etc/wisp/keymap.bin", Source: keymapFile})
	}

	// 2. modules
	if b, err := os.ReadFile(filepath.Join(confDir, "modules")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			if line = strings.TrimSpace(line); line != "" {
				m.Modules = append(m.Modules, line)
			}
		}
	} else {
		m.Modules = append(m.Modules, defaultModules...)
	}

	// 2b. firmware: the files the selected modules name, unless wisp.conf says firmware = none;
	//     microcode: the CPU microcode as an early cpio, unless microcode = none
	if conf["firmware"] != "none" {
		m.Firmware = "modules"
	}
	if conf["microcode"] != "none" {
		m.Microcode = "all"
	}

	// 2c. the blacklist of modprobe's configuration: modules the coldplug must not load on an alias match
	if bl := readBlacklist(modprobeDirs...); len(bl) > 0 {
		if err := os.WriteFile(filepath.Join(stage, "modules.blacklist"), []byte(strings.Join(bl, "\n")+"\n"), 0o644); err != nil {
			return nil, nil, err
		}
		m.Files = append(m.Files, initrd.FileSpec{Archive: "/etc/wisp/modules.blacklist", Source: filepath.Join(stage, "modules.blacklist")})
	}

	// 3. the volume table
	if b, err := os.ReadFile(filepath.Join(confDir, "lvm.tab")); err == nil {
		if err := os.WriteFile(filepath.Join(stage, "lvm.tab"), b, 0o644); err != nil {
			return nil, nil, err
		}
		m.Files = append(m.Files, initrd.FileSpec{Archive: "/etc/wisp/lvm.tab", Source: filepath.Join(stage, "lvm.tab")})
		facts.volumes = true
	} else if lay.lvmTab != "" {
		if err := os.WriteFile(filepath.Join(stage, "lvm.tab"), []byte(lay.lvmTab), 0o644); err != nil {
			return nil, nil, err
		}
		m.Files = append(m.Files, initrd.FileSpec{Archive: "/etc/wisp/lvm.tab", Source: filepath.Join(stage, "lvm.tab")})
		facts.volumes = true
	}

	// 4. a detached header copy, if configured
	if h := conf["luks.header"]; h != "" {
		if _, err := os.Stat(h); err != nil {
			return nil, nil, fmt.Errorf("luks.header %s: %w", h, err)
		}
		m.Files = append(m.Files, initrd.FileSpec{Archive: h, Source: h})
	}

	// 4b. the LUKS table: keyslots, digests and segments as the init needs them,
	//     read from the header now, so that the init never parses the header
	if key != "none" {
		src := conf["luks.header"]
		if src == "" {
			dev, err := luks.FindByUUID(conf["luks.uuid"])
			if err != nil {
				return nil, nil, fmt.Errorf("luks.uuid %s: %w (the container must be present to record its header)", conf["luks.uuid"], err)
			}
			src = dev
		}
		tab, omitted, err := luksmeta.Inspect(src)
		if err != nil {
			return nil, nil, err
		}
		facts.omitted = omitted
		if err := os.WriteFile(filepath.Join(stage, "luks.tab"), tab.Marshal(), 0o644); err != nil {
			return nil, nil, err
		}
		m.Files = append(m.Files, initrd.FileSpec{Archive: lukstab.Path, Source: filepath.Join(stage, "luks.tab")})
		for _, s := range tab.Segments {
			facts.ciphers = append(facts.ciphers, s.Encryption)
		}
	}

	// 4c. the boot list: what the kernel would ask modprobe for on the way to
	//     the root and no device asks for, the algorithms of the segment cipher
	//     (cipher.go) and the root file system's driver; dm_mod and dm_crypt
	//     come first without being named (internal/initrd.BootList)
	load, err := cipherLoad(facts.ciphers)
	if err != nil {
		return nil, nil, fmt.Errorf("luks.uuid %s: %w", conf["luks.uuid"], err)
	}
	m.Load = load
	if facts.rootFS != "" {
		m.Load = append(m.Load, "fs-"+facts.rootFS)
	} else {
		m.Load = append(m.Load, unknownRootLoad...)
	}

	// 5. a key provider and its configuration
	pf, err := providerFiles(key, providerRoot, filepath.Join(confDir, "key"))
	if err != nil {
		return nil, nil, err
	}
	m.Files = append(m.Files, pf...)
	return m, facts, nil
}

// modprobeDirs are where modprobe reads its configuration, the directory
// whose file wins over one of the same name first: the administrator's,
// then the packages' (Ubuntu's kernel package blacklists its watchdog
// drivers in /lib/modprobe.d). kmod also reads /run/modprobe.d, which holds
// state of the running system, not configuration: the initramfs, and what
// wisp check compares it with, should not depend on it.
var modprobeDirs = []string{"/etc/modprobe.d", "/usr/local/lib/modprobe.d", "/lib/modprobe.d", "/usr/lib/modprobe.d"}

// readBlacklist collects the `blacklist <module>` lines of the *.conf files
// in dirs as modprobe takes them: of files with the same name only the one in
// the earliest directory counts, so an empty file or a link to /dev/null in
// /etc/modprobe.d masks a package's (and /lib and /usr/lib, one directory
// after the /usr merge, are read once). Such a module is not loaded on an
// alias match, only as an explicit dependency. Sorted, canonical keys.
func readBlacklist(dirs ...string) []string {
	chosen := map[string]string{}
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
		for _, f := range files {
			base := filepath.Base(f)
			if strings.HasPrefix(base, ".") {
				continue
			}
			if _, ok := chosen[base]; ok {
				continue
			}
			if fi, err := os.Stat(f); err != nil || fi.IsDir() {
				continue
			}
			chosen[base] = f
		}
	}
	names := make([]string, 0, len(chosen))
	for n := range chosen {
		names = append(names, n)
	}
	sort.Strings(names)
	set := map[string]bool{}
	for _, n := range names {
		b, err := os.ReadFile(chosen[n])
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			fs := strings.Fields(line)
			if len(fs) == 2 && fs[0] == "blacklist" {
				set[kmod.Key(fs[1])] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// parseConf reads key=value lines, keeping the first-seen order of the keys.
func parseConf(s string) (map[string]string, []string) {
	out := map[string]string{}
	var order []string
	for _, line := range strings.Split(s, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if _, seen := out[k]; !seen {
			order = append(order, k)
		}
		out[k] = v
	}
	return out, order
}
