// SPDX-License-Identifier: GPL-2.0-only

package initrd

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"wisp/internal/kmod"
	"wisp/internal/modtab"
)

// readCpio is a minimal newc reader for checking our own output.
type member struct {
	name string
	mode uint32
	data []byte
}

func readCpio(t *testing.T, b []byte) []member {
	t.Helper()
	var out []member
	p := 0
	for {
		if string(b[p:p+6]) != cpioMagic {
			t.Fatalf("bad magic at %d", p)
		}
		f := func(i int) uint64 {
			v, err := strconv.ParseUint(string(b[p+6+8*i:p+6+8*i+8]), 16, 32)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
		mode, size, namesize := uint32(f(1)), int(f(6)), int(f(11))
		p += 110
		name := string(b[p : p+namesize-1])
		p += namesize
		for p%4 != 0 {
			p++
		}
		data := b[p : p+size]
		p += size
		for p%4 != 0 {
			p++
		}
		if name == trailer {
			return out
		}
		out = append(out, member{name, mode, data})
	}
}

func sampleEntries() []Entry {
	return []Entry{
		{"usr/bin/tool", modeFile | 0o755, []byte("binary-ish\x00\x01")},
		{"init", modeFile | 0o755, []byte("hello init\n")},
		{"etc/cmdline", modeFile | 0o644, []byte("root=/dev/mapper/x\n")},
		{"usr/modules", modeLink | 0o777, []byte("../lib/modules")},
		{"usr", modeDir | 0o755, nil},
		{"usr/bin", modeDir | 0o755, nil},
		{"etc", modeDir | 0o755, nil},
	}
}

func TestCpioDeterministic(t *testing.T) {
	a := WriteCpio(sampleEntries(), 0)
	b := WriteCpio(sampleEntries(), 0)
	if !bytes.Equal(a, b) {
		t.Fatal("two runs differ")
	}
	if bytes.Equal(a, WriteCpio(sampleEntries(), 1700000000)) {
		t.Fatal("source epoch has no effect: mtime not pinned?")
	}
	changed := sampleEntries()
	changed[1].Data = []byte("changed\n")
	if bytes.Equal(a, WriteCpio(changed, 0)) {
		t.Fatal("a content change is invisible in the archive")
	}
}

func TestCpioStructure(t *testing.T) {
	ms := readCpio(t, WriteCpio(sampleEntries(), 0))
	var names []string
	for _, m := range ms {
		names = append(names, m.name)
	}
	want := []string{"etc", "etc/cmdline", "init", "usr", "usr/bin", "usr/bin/tool", "usr/modules"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("order %v, want %v", names, want)
	}
	for _, m := range ms {
		switch m.name {
		case "usr/modules":
			if m.mode&0o170000 != modeLink || string(m.data) != "../lib/modules" {
				t.Fatalf("symlink lost: %+v", m)
			}
		case "usr/bin/tool":
			if m.mode != modeFile|0o755 {
				t.Fatalf("exec bit lost: %o", m.mode)
			}
		}
	}
	if _, err := exec.LookPath("cpio"); err == nil {
		cmd := exec.Command("cpio", "-itv")
		cmd.Stdin = bytes.NewReader(WriteCpio(sampleEntries(), 0))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cpio -itv: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "usr/bin/tool") {
			t.Fatalf("cpio did not list usr/bin/tool:\n%s", out)
		}
	}
}

func TestTreeParents(t *testing.T) {
	tr := NewTree()
	if err := tr.AddFile("/lib/modules/1.0/kernel/x.ko", []byte("m"), false); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddSymlink("lib64", "usr/lib64"); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddSymlink("lib64", "usr/lib64"); err != nil { // identical link accepted
		t.Fatal(err)
	}
	if err := tr.AddSymlink("lib64", "elsewhere"); err == nil {
		t.Fatal("conflicting symlink accepted")
	}
	ms := readCpio(t, WriteCpio(tr.Entries(), 0))
	var names []string
	for _, m := range ms {
		names = append(names, m.name)
	}
	want := []string{"lib", "lib/modules", "lib/modules/1.0", "lib/modules/1.0/kernel", "lib/modules/1.0/kernel/x.ko", "lib64"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("%v", names)
	}
}

func TestWalkTreeMatchesInMemory(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "usr/bin"), 0o755)
	os.MkdirAll(filepath.Join(dir, "etc"), 0o755)
	os.WriteFile(filepath.Join(dir, "init"), []byte("hello init\n"), 0o755)
	os.WriteFile(filepath.Join(dir, "usr/bin/tool"), []byte("binary-ish\x00\x01"), 0o755)
	os.WriteFile(filepath.Join(dir, "etc/cmdline"), []byte("root=/dev/mapper/x\n"), 0o644)
	os.Symlink("../lib/modules", filepath.Join(dir, "usr/modules"))
	walked, err := WalkTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(WriteCpio(walked, 0), WriteCpio(sampleEntries(), 0)) {
		t.Fatal("walked tree and in-memory tree produce different archives")
	}
}

func TestManifestRoundTrip(t *testing.T) {
	text := "# comment\nformat = 2\nkernel = 6.1.0-test\nsource_epoch = 7\n\n[modules]\nnvme\n+dir:kernel/fs\n-dir:kernel/fs/nfs\n\n[cmdline]\nroot=/dev/mapper/root quiet # not a comment\n\n[files]\n/init = init\n/lib64 = link:usr/lib64\n"
	m, err := ParseManifestString(text, "/x")
	if err != nil {
		t.Fatal(err)
	}
	if m.Kernel != "6.1.0-test" || m.SourceEpoch != 7 || len(m.Modules) != 3 || m.CmdlineString() != "root=/dev/mapper/root quiet # not a comment" {
		t.Fatalf("%+v", m)
	}
	if len(m.Files) != 2 || m.Files[0].Source != "init" || m.Files[1].Link != "usr/lib64" {
		t.Fatalf("%+v", m.Files)
	}
	again, err := ParseManifestString(m.String(), "/x")
	if err != nil {
		t.Fatal(err)
	}
	if again.String() != m.String() {
		t.Fatalf("round trip differs:\n%s\n%s", m.String(), again.String())
	}
	if _, err := ParseManifestString("format = 2\n[modules]\nx\n", "/x"); err == nil {
		t.Fatal("missing kernel accepted")
	}
	if !strings.HasPrefix(m.String(), "format        = 2\n") {
		t.Fatalf("the rendered manifest does not start with the format line:\n%s", m.String())
	}
}

// A reader refuses what it does not understand instead of building a
// different archive from it.
func TestManifestFormat(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"no format line", "kernel = x\n", "starts with `format = 2`"},
		{"empty", "# only a comment\n\n", "starts with `format = 2`"},
		{"format not first", "kernel = x\nformat = 2\n", "starts with `format = 2`"},
		{"section first", "[modules]\nx\n", "starts with `format = 2`"},
		{"newer format", "format = 3\nkernel = x\nprovider = tpm 0.2.0\n", "manifest format 3, this wisp reads formats 1 and 2"},
		{"[load] in format 1", "format = 1\nkernel = x\n[load]\nfs-ext4\n", "line 3: [load] is format 2, this manifest says format 1"},
		{"format zero", "format = 0\nkernel = x\n", "manifest format 0"},
		{"format not a number", "format = one\nkernel = x\n", "format \"one\""},
		{"format twice", "format = 2\nkernel = x\nformat = 2\n", "appears once"},
		{"unknown key", "format = 2\nkernel = x\nprovider = tpm 0.2.0\n", "line 3: unknown key \"provider\""},
		{"misspelt key", "format = 2\nkernel = x\nfirmwares = modules\n", "unknown key \"firmwares\""},
		{"line without =", "format = 2\nkernel = x\nnvme\n", "line 3: line without '='"},
		{"unknown section", "format = 2\nkernel = x\n[debs]\na=1\n", "unknown section [debs]"},
	} {
		_, err := ParseManifestString(c.text, "/x")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want it to contain %q", c.name, err, c.want)
		}
	}
	// comments and blank lines may precede the format line
	if _, err := ParseManifestString("\n# built by hand\n\nformat = 2\nkernel = x\n", "/x"); err != nil {
		t.Errorf("comments before the format line: %v", err)
	}
	// format 1, the manifest of 0.5.0 and earlier, is format 2 without [load];
	// it is written back as format 2
	m, err := ParseManifestString("format = 1\nkernel = x\n[modules]\nnvme\n", "/x")
	if err != nil || len(m.Load) != 0 || !strings.HasPrefix(m.String(), "format        = 2\n") {
		t.Errorf("format 1: %v %+v", err, m)
	}
}

// makeKo builds a tiny ELF64 module whose .modinfo carries depends= and name=,
// plus any further fields given as "key=value" (alias=, softdep=, firmware=).
func makeKo(t *testing.T, path, deps string, extra ...string) {
	t.Helper()
	if _, err := exec.LookPath("objcopy"); err != nil {
		t.Skip("objcopy not installed")
	}
	name := strings.TrimSuffix(filepath.Base(path), ".ko")
	bin := path + ".modinfo"
	os.MkdirAll(filepath.Dir(path), 0o755)
	info := "depends=" + deps + "\x00name=" + name + "\x00license=GPL\x00"
	for _, e := range extra {
		info += e + "\x00"
	}
	if err := os.WriteFile(bin, []byte(info), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("objcopy", "-I", "binary", "-O", "elf64-x86-64",
		"--rename-section", ".data=.modinfo", bin, path).CombinedOutput(); err != nil {
		t.Fatalf("objcopy: %v: %s", err, out)
	}
	os.Remove(bin)
}

// The selector semantics: a broad set with cutouts, a dependency inside a
// cutout is still pulled, whole-component matching, canonical order, and
// the build is byte-identical across runs.
func TestResolveSelectorsAndBuild(t *testing.T) {
	root := t.TempDir()
	const ver = "9.9.9-test"
	mod := filepath.Join(root, ver)
	mk := func(rp, deps string, extra ...string) { makeKo(t, filepath.Join(mod, rp), deps, extra...) }
	mk("kernel/crypto/aes.ko", "", "alias=crypto-aes")
	mk("kernel/drivers/base.ko", "")
	mk("kernel/drivers/char/tpm.ko", "", "alias=acpi*:MSFT0101:*", "alias=of:N*T*Ctcg,tpm-tis-i2c")
	mk("kernel/drivers/mid.ko", "base", "softdep=pre: aes post: helper")
	mk("kernel/fs/ext4.ko", "mid", "alias=fs-ext4", "alias=fs-ext3")
	mk("kernel/fs/netfs.ko", "helper")
	mk("kernel/drivers/net/helper.ko", "")
	mk("kernel/drivers/net/e1000.ko", "")
	mk("kernel/drivers/gpu/drm.ko", "")
	mk("sound/core/snd.ko", "")
	mk("kernel/drivers-foo/foo.ko", "")
	os.WriteFile(filepath.Join(mod, "modules.builtin"), []byte("kernel/drivers/builtin-thing.ko\n"), 0o644)

	tree := kmod.Load(mod)
	res, err := Resolve([]string{"builtin_thing", "+dir:kernel/drivers", "+dir:kernel/fs", "+dir:kernel/crypto",
		"-dir:kernel/drivers/net", "-dir:kernel/drivers/gpu", "-dir:sound"}, tree)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"kernel/crypto/aes.ko",
		"kernel/drivers/base.ko",
		"kernel/drivers/char/tpm.ko",
		"kernel/drivers/mid.ko",
		"kernel/fs/ext4.ko",
		"kernel/drivers/net/helper.ko", // dependency inside a cutout: still pulled
		"kernel/fs/netfs.ko",
	}
	if !reflect.DeepEqual(res.Order, want) {
		t.Fatalf("order\n got %v\nwant %v", res.Order, want)
	}
	if !reflect.DeepEqual(res.Builtin, []string{"builtin_thing"}) || len(res.Missing) != 0 {
		t.Fatalf("builtin %v missing %v", res.Builtin, res.Missing)
	}
	if r, _ := Resolve([]string{"nosuch"}, tree); !reflect.DeepEqual(r.Missing, []string{"nosuch"}) {
		t.Fatalf("missing: %v", r.Missing)
	}
	if len(res.Table) != len(want) || res.Table[0].Key != "aes" || res.Table[0].Aliases[0] != "crypto-aes" {
		t.Fatalf("table: %+v", res.Table)
	}
	for _, m := range res.Table {
		if m.Key == "tpm" && !reflect.DeepEqual(m.Aliases, []string{"acpi*:MSFT0101:*", "of:N*T*Ctcg,tpm-tis-i2c"}) {
			t.Fatalf("tpm aliases: %v", m.Aliases)
		}
		if m.Key == "mid" && (!reflect.DeepEqual(m.SoftPre, []string{"aes"}) || !reflect.DeepEqual(m.SoftPost, []string{"helper"})) {
			t.Fatalf("mid softdeps: %v %v", m.SoftPre, m.SoftPost)
		}
	}

	initPath := filepath.Join(root, "init")
	os.WriteFile(initPath, []byte("#!/bin/sh\n"), 0o755)
	m, err := ParseManifestString("format = 2\nkernel = "+ver+"\n[modules]\next4\n[files]\n/init = init\n/lib64 = link:usr/lib64\n", root)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Build(m, root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Build(m, root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Cpio, b.Cpio) {
		t.Fatal("two builds differ")
	}
	// the module table: exactly the emitted modules, their .modinfo as the init
	// needs it, and the kernel's builtin list (modtab)
	wantTable := "wisp-modules 2\n" +
		"builtin\tbuiltin_thing\n" +
		"module\tbase\tkernel/drivers/base.ko\t\t\t\t\n" +
		"module\text4\tkernel/fs/ext4.ko\tmid\t\t\tfs-ext4 fs-ext3\n" +
		"module\tmid\tkernel/drivers/mid.ko\tbase\taes\thelper\t\n"
	var names []string
	for _, x := range readCpio(t, a.Cpio) {
		names = append(names, x.name)
		if x.name == "lib/modules/"+ver+"/"+modtab.Name && string(x.data) != wantTable {
			t.Fatalf("%s:\n%s\nwant:\n%s", modtab.Name, x.data, wantTable)
		}
	}
	wantNames := []string{"dev", "etc", "init", "lib", "lib/modules", "lib/modules/" + ver, "lib/modules/" + ver + "/kernel",
		"lib/modules/" + ver + "/kernel/drivers", "lib/modules/" + ver + "/kernel/drivers/base.ko", "lib/modules/" + ver + "/kernel/drivers/mid.ko",
		"lib/modules/" + ver + "/kernel/fs", "lib/modules/" + ver + "/kernel/fs/ext4.ko", "lib/modules/" + ver + "/" + modtab.Name,
		"lib64", "proc", "run", "sys"}
	if !reflect.DeepEqual(names, wantNames) {
		t.Fatalf("archive members\n got %v\nwant %v", names, wantNames)
	}
	z1, _ := CompressZstd(a.Cpio)
	z2, _ := CompressZstd(a.Cpio)
	if !bytes.Equal(z1, z2) {
		t.Fatal("zstd output not deterministic")
	}
	t.Logf("cpio %d bytes sha256 %s, zstd %d bytes", len(a.Cpio), a.SHA256(), len(z1))
	if len(hex.EncodeToString([]byte{1})) != 2 {
		t.Fatal("unreachable")
	}
}

// A cutout holds against dependencies: a module that only a dependency
// brings in from an excluded subtree is in the archive and in Pulled, and the
// archive's module table carries no alias patterns for it, so the coldplug
// never loads it for a device of its own. Named, it keeps them; outside any
// cutout, as with uas and usb-storage, nothing changes; and the resolution's
// own table keeps every alias for BootList and the checks.
func TestResolvePulledFromCutoutLoadOnlyAsDependency(t *testing.T) {
	root := t.TempDir()
	const ver = "9.9.9-test"
	mod := filepath.Join(root, ver)
	mk := func(rp, deps string, extra ...string) { makeKo(t, filepath.Join(mod, rp), deps, extra...) }
	mk("kernel/drivers/vfio/pci/gpu-vfio-pci.ko", "gpu", "alias=vfio_pci:v00008086d000064A0sv*sd*bc*sc*i*")
	mk("kernel/drivers/gpu/drm/gpu/gpu.ko", "drm-helper", "alias=pci:v00008086d000064A0sv*sd*bc*sc*i*")
	mk("kernel/drivers/gpu/drm/drm-helper.ko", "")
	mk("kernel/drivers/usb/storage/usb-storage.ko", "", "alias=usb:v*p*d*dc*dsc*dp*ic08isc06ip50in*")
	mk("kernel/drivers/usb/storage/uas.ko", "usb-storage", "alias=usb:v*p*d*dc*dsc*dp*ic08isc06ip62in*")
	initPath := filepath.Join(root, "init")
	os.WriteFile(initPath, []byte("#!/bin/sh\n"), 0o755)

	table := func(entries ...string) (*Result, map[string]string) {
		t.Helper()
		m := &Manifest{Kernel: ver, Dir: root, Modules: entries, Files: []FileSpec{{Archive: "/init", Source: initPath}}}
		r, err := Build(m, root)
		if err != nil {
			t.Fatal(err)
		}
		aliases := map[string]string{}
		for _, x := range readCpio(t, r.Cpio) {
			if x.name != "lib/modules/"+ver+"/"+modtab.Name {
				continue
			}
			tab, err := modtab.Parse(x.data)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range tab.Modules {
				aliases[m.Key] = strings.Join(m.Aliases, " ")
			}
		}
		return r, aliases
	}

	r, got := table("+dir:kernel", "-dir:kernel/drivers/gpu")
	if !reflect.DeepEqual(r.Resolution.Pulled, []string{"drm_helper", "gpu"}) {
		t.Fatalf("pulled: %v", r.Resolution.Pulled)
	}
	want := map[string]string{
		"gpu_vfio_pci": "vfio_pci:v00008086d000064A0sv*sd*bc*sc*i*",
		"gpu":          "", // in the archive, loads with gpu_vfio_pci only
		"drm_helper":   "",
		"usb_storage":  "usb:v*p*d*dc*dsc*dp*ic08isc06ip50in*",
		"uas":          "usb:v*p*d*dc*dsc*dp*ic08isc06ip62in*",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("aliases in the archive\n got %v\nwant %v", got, want)
	}
	for _, m := range r.Resolution.Table {
		if m.Key == "gpu" && len(m.Aliases) != 1 {
			t.Fatalf("the resolution's table lost gpu's aliases: %+v", m)
		}
	}

	// named, the driver is selected: it keeps its aliases, its helper does not
	r, got = table("+dir:kernel", "-dir:kernel/drivers/gpu", "gpu")
	if !reflect.DeepEqual(r.Resolution.Pulled, []string{"drm_helper"}) || got["gpu"] == "" {
		t.Fatalf("named: pulled %v, gpu aliases %q", r.Resolution.Pulled, got["gpu"])
	}
	// names alone cut nothing out: dependencies keep their aliases
	r, got = table("uas", "gpu_vfio_pci")
	if len(r.Resolution.Pulled) != 0 || got["usb_storage"] == "" || got["gpu"] == "" {
		t.Fatalf("names only: pulled %v, aliases %v", r.Resolution.Pulled, got)
	}
}

// A directory selector takes what the tree can load: a selected module whose
// dependency closure reaches something that is neither a module nor builtin
// is left out and reported, nothing is pulled in on its behalf, and neither
// the table nor the firmware set knows it. The same module asked for by name
// is a demand, and the build refuses.
func TestResolveLeavesOutWhatTheTreeCannotLoad(t *testing.T) {
	root := t.TempDir()
	const ver = "9.9.9-test"
	mod := filepath.Join(root, ver)
	mk := func(rp, deps string, extra ...string) { makeKo(t, filepath.Join(mod, rp), deps, extra...) }
	mk("kernel/drivers/base.ko", "")
	mk("kernel/drivers/ok.ko", "builtin_thing,base")
	mk("kernel/drivers/cam/loop.ko", "videodev", "firmware=cam/loop.bin") // as Ubuntu's linux-modules ships v4l2loopback
	mk("kernel/drivers/cam/sensor.ko", "bridge,glue,base")
	mk("kernel/media/bridge.ko", "videodev,mc")
	mk("kernel/media/glue.ko", "")
	os.WriteFile(filepath.Join(mod, "modules.builtin"), []byte("kernel/drivers/builtin-thing.ko\n"), 0o644)
	tree := kmod.Load(mod)

	res, err := Resolve([]string{"+dir:kernel/drivers"}, tree)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"kernel/drivers/base.ko", "kernel/drivers/ok.ko"}; !reflect.DeepEqual(res.Order, want) {
		t.Fatalf("order\n got %v\nwant %v", res.Order, want)
	}
	wantSkipped := []Skipped{
		{Path: "kernel/drivers/cam/loop.ko", Lacks: []string{"videodev"}},
		{Path: "kernel/drivers/cam/sensor.ko", Lacks: []string{"mc", "videodev"}}, // through bridge
	}
	if !reflect.DeepEqual(res.Skipped, wantSkipped) {
		t.Fatalf("skipped\n got %+v\nwant %+v", res.Skipped, wantSkipped)
	}
	if len(res.Missing) != 0 || !reflect.DeepEqual(res.Builtin, []string{"builtin_thing"}) {
		t.Fatalf("missing %v builtin %v", res.Missing, res.Builtin)
	}
	if len(res.Firmware) != 0 {
		t.Fatalf("firmware of a module that was left out: %v", res.Firmware)
	}
	if len(res.Table) != 2 || res.Table[0].Key != "base" || res.Table[1].Key != "ok" {
		t.Fatalf("table: %+v", res.Table)
	}

	// by name it is a demand; the selector then has nothing left to say about it
	r, err := Resolve([]string{"loop", "+dir:kernel/drivers"}, tree)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Missing, []string{"videodev"}) || !reflect.DeepEqual(r.Skipped, wantSkipped[1:]) {
		t.Fatalf("missing %v skipped %+v", r.Missing, r.Skipped)
	}

	os.WriteFile(filepath.Join(root, "init"), []byte("#!/bin/sh\n"), 0o755)
	manifest := func(entry string) *Manifest {
		m, err := ParseManifestString("format = 2\nkernel = "+ver+"\n[modules]\n"+entry+"\n[files]\n/init = init\n", root)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	built, err := Build(manifest("+dir:kernel/drivers"), root)
	if err != nil {
		t.Fatalf("a selector over a tree with an unloadable module must build: %v", err)
	}
	for _, x := range readCpio(t, built.Cpio) {
		if strings.Contains(x.name, "/cam") || strings.Contains(x.name, "/media") {
			t.Fatalf("%s is in the archive", x.name)
		}
		if x.name == "lib/modules/"+ver+"/"+modtab.Name && (bytes.Contains(x.data, []byte("loop")) || bytes.Contains(x.data, []byte("sensor"))) {
			t.Fatalf("%s names a module that was left out:\n%s", modtab.Name, x.data)
		}
	}
	if len(built.Resolution.Skipped) != 2 {
		t.Fatalf("skipped: %+v", built.Resolution.Skipped)
	}
	if _, err := Build(manifest("sensor"), root); err == nil || !strings.Contains(err.Error(), "mc, videodev") {
		t.Fatalf("a named module without its dependencies must fail the build, got %v", err)
	}
}

// Firmware placement: names come from the modules' firmware= fields, files
// are taken from the firmware root with their compressed suffix, symlink
// chains are kept as links plus one copy of the target, absent names are
// reported, and the archive is deterministic.
func TestFirmwarePlacement(t *testing.T) {
	root := t.TempDir()
	const ver = "9.9.9-fw"
	mod := filepath.Join(root, ver)
	if _, err := exec.LookPath("objcopy"); err != nil {
		t.Skip("objcopy not installed")
	}
	name := "gpu"
	bin := filepath.Join(root, "modinfo")
	os.MkdirAll(filepath.Join(mod, "kernel/drivers/gpu"), 0o755)
	os.WriteFile(bin, []byte("depends=\x00name="+name+"\x00firmware=vendor/a.bin\x00firmware=vendor/b.bin\x00firmware=alias/real.bin\x00firmware=vendor/missing.bin\x00"), 0o644)
	if out, err := exec.Command("objcopy", "-I", "binary", "-O", "elf64-x86-64", "--rename-section", ".data=.modinfo", bin, filepath.Join(mod, "kernel/drivers/gpu/gpu.ko")).CombinedOutput(); err != nil {
		t.Fatalf("objcopy: %v: %s", err, out)
	}
	fw := filepath.Join(root, "firmware")
	os.MkdirAll(filepath.Join(fw, "vendor"), 0o755)
	os.WriteFile(filepath.Join(fw, "vendor/a.bin.zst"), []byte("A-COMPRESSED"), 0o644) // shipped compressed
	os.WriteFile(filepath.Join(fw, "vendor/real.bin"), []byte("B-REAL"), 0o644)        // the real file
	os.Symlink("real.bin", filepath.Join(fw, "vendor/b.bin"))                          // b.bin -> real.bin
	os.Symlink("vendor", filepath.Join(fw, "alias"))                                   // alias/ -> vendor/ (directory symlink)
	old := FirmwareRoot
	FirmwareRoot = fw
	defer func() { FirmwareRoot = old }()

	os.WriteFile(filepath.Join(root, "init"), []byte("#!/bin/sh\n"), 0o755)
	m, err := ParseManifestString("format = 2\nkernel = "+ver+"\nfirmware = modules\n[modules]\ngpu\n[files]\n/init = init\n", root)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := Build(m, root)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := Build(m, root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r1.Cpio, r2.Cpio) {
		t.Fatal("firmware build not deterministic")
	}
	if !reflect.DeepEqual(r1.FirmwareMissing, []string{"vendor/missing.bin"}) || r1.FirmwareFiles != 4 {
		t.Fatalf("placed %d, missing %v", r1.FirmwareFiles, r1.FirmwareMissing)
	}
	got := map[string]member{}
	for _, x := range readCpio(t, r1.Cpio) {
		got[x.name] = x
	}
	if x, ok := got["lib/firmware/vendor/a.bin.zst"]; !ok || string(x.data) != "A-COMPRESSED" {
		t.Fatalf("compressed firmware missing: %+v", x)
	}
	if x, ok := got["lib/firmware/vendor/b.bin"]; !ok || x.mode&0o170000 != modeLink || string(x.data) != "real.bin" {
		t.Fatalf("symlink not kept: %+v", x)
	}
	if x, ok := got["lib/firmware/vendor/real.bin"]; !ok || string(x.data) != "B-REAL" {
		t.Fatalf("symlink target missing: %+v", x)
	}
	if _, ok := got["lib/firmware/vendor/missing.bin"]; ok {
		t.Fatal("absent firmware appeared")
	}
	if x, ok := got["lib/firmware/alias"]; !ok || x.mode&0o170000 != modeLink || string(x.data) != "vendor" {
		t.Fatalf("directory symlink not kept: %+v", x)
	}
	if _, ok := got["lib/firmware/alias/real.bin"]; ok {
		t.Fatal("file duplicated under the directory symlink instead of shared")
	}
	// without the firmware key nothing is placed
	m2, _ := ParseManifestString("format = 2\nkernel = "+ver+"\n[modules]\ngpu\n[files]\n/init = init\n", root)
	r3, err := Build(m2, root)
	if err != nil {
		t.Fatal(err)
	}
	if r3.FirmwareFiles != 0 || len(r3.Cpio) >= len(r1.Cpio) {
		t.Fatal("firmware placed without the key")
	}
	if _, err := ParseManifestString("format = 2\nkernel = x\nfirmware = maybe\n", root); err == nil {
		t.Fatal("bad firmware value accepted")
	}
}

func TestMicrocodeCpio(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "amd-ucode"), 0o755)
	os.MkdirAll(filepath.Join(root, "intel-ucode"), 0o755)
	os.WriteFile(filepath.Join(root, "amd-ucode/microcode_amd.bin"), []byte("AMD1"), 0o644)
	os.WriteFile(filepath.Join(root, "amd-ucode/microcode_amd_fam17h.bin"), []byte("AMD2"), 0o644)
	os.WriteFile(filepath.Join(root, "amd-ucode/README"), []byte("no"), 0o644)
	os.WriteFile(filepath.Join(root, "intel-ucode/06-8e-09"), []byte("I1"), 0o644)
	os.WriteFile(filepath.Join(root, "intel-ucode/06-55-04"), []byte("I0"), 0o644)
	a, err := MicrocodeCpio(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := MicrocodeCpio(root, 0)
	if !bytes.Equal(a, b) {
		t.Fatal("not deterministic")
	}
	got := map[string]string{}
	for _, m := range readCpio(t, a) {
		got[m.name] = string(m.data)
	}
	if got["kernel/x86/microcode/AuthenticAMD.bin"] != "AMD1AMD2" || got["kernel/x86/microcode/GenuineIntel.bin"] != "I0I1" {
		t.Fatalf("%#v", got)
	}
	if n, _ := MicrocodeCpio(t.TempDir(), 0); n != nil {
		t.Fatal("expected nil without microcode directories")
	}
	if _, err := ParseManifestString("format = 2\nkernel = x\nmicrocode = some\n", root); err == nil {
		t.Fatal("bad microcode value accepted")
	}
}

// A parent that exists as a file or a link leaves the entry below it without
// a directory; the tree refuses instead of writing such an archive.
func TestTreeRefusesAParentThatIsNotADirectory(t *testing.T) {
	tr := NewTree()
	if err := tr.AddFile("usr/lib", []byte("x"), false); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("usr/lib/wisp/key/tpm", []byte("y"), true); err == nil || !strings.Contains(err.Error(), "usr/lib exists and is not a directory") {
		t.Fatalf("file below a file: %v", err)
	}
	if err := tr.AddSymlink("lib64", "usr/lib64"); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("lib64/ld.so", []byte("z"), true); err == nil {
		t.Fatal("file below a symlink accepted")
	}
	if err := tr.AddDir("lib64/x"); err == nil {
		t.Fatal("directory below a symlink accepted")
	}
	if err := tr.AddDir("usr/share/wisp"); err != nil {
		t.Fatalf("an ordinary directory: %v", err)
	}
	// nothing half-added: the refused paths left no entries behind
	for _, e := range tr.Entries() {
		if strings.HasPrefix(e.Name, "usr/lib/") || strings.HasPrefix(e.Name, "lib64/") {
			t.Fatalf("left behind: %s", e.Name)
		}
	}
}

// A newc header field holds eight hex digits. What does not fit is refused,
// not written with a truncated size.
func TestNewcFieldLimit(t *testing.T) {
	old := maxField
	maxField = 8
	defer func() { maxField = old }()

	tr := NewTree()
	if err := tr.AddFile("a", make([]byte, 8), false); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if err := tr.AddFile("b", make([]byte, 9), false); err == nil || !strings.Contains(err.Error(), "do not fit a newc size field") {
		t.Fatalf("over the limit: %v", err)
	}
	if err := tr.AddSymlink("c", "123456789"); err == nil {
		t.Fatal("a link target over the limit was accepted")
	}
	if err := tr.AddFile("12345678", nil, false); err == nil {
		t.Fatal("a name that does not fit with its NUL was accepted")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("WriteCpio wrote an entry that does not fit")
		}
	}()
	WriteCpio([]Entry{{Name: "x", Mode: modeFile | 0o644, Data: make([]byte, 9)}}, 0)
}

// The boot list and the softdeps: names resolved as modprobe would look them
// up, against the emitted modules and the kernel's built-in list. The tree is
// shaped like Debian's 6.1 kernel: xts, ecb, ext4 and crc32c are modules, the
// generic AES and SHA-256 are built in, and two modules (one generic, one for
// a CPU feature) serve crypto-crc32c.
func TestBootListAndSoftdeps(t *testing.T) {
	root := t.TempDir()
	const ver = "9.9.9-test"
	mod := filepath.Join(root, ver)
	mk := func(rp, deps string, extra ...string) { makeKo(t, filepath.Join(mod, rp), deps, extra...) }
	mk("kernel/drivers/md/dm-mod.ko", "")
	mk("kernel/drivers/md/dm-crypt.ko", "dm-mod")
	mk("kernel/crypto/xts.ko", "", "alias=crypto-xts", "alias=xts", "softdep=pre: ecb")
	mk("kernel/crypto/ecb.ko", "", "alias=crypto-ecb", "alias=ecb")
	mk("kernel/crypto/crypto_simd.ko", "")
	mk("kernel/arch/x86/crypto/aesni-intel.ko", "crypto_simd", "alias=crypto-aes", "alias=aes", "alias=cpu:type:x86,ven*fam*mod*:feature:*0099*")
	mk("kernel/crypto/crc32c_generic.ko", "", "alias=crypto-crc32c", "alias=crc32c")
	mk("kernel/arch/x86/crypto/crc32c-intel.ko", "", "alias=crypto-crc32c", "alias=crc32c", "alias=cpu:type:x86,ven*fam*mod*:feature:*0094*")
	mk("kernel/crypto/blake2b_generic.ko", "", "alias=crypto-blake2b-256", "alias=blake2b-256")
	mk("kernel/lib/libcrc32c.ko", "", "softdep=pre: crc32c")
	mk("kernel/fs/jbd2/jbd2.ko", "", "softdep=pre: crypto-crc32c")
	mk("kernel/fs/ext4/ext4.ko", "jbd2", "alias=fs-ext4", "alias=fs-ext3", "softdep=pre: crypto-crc32c")
	mk("kernel/fs/btrfs/btrfs.ko", "libcrc32c", "alias=fs-btrfs", "softdep=pre: blake2b-256 pre: sha256 pre: crypto-crc32c post: nosuch-thing")
	os.WriteFile(filepath.Join(mod, "modules.builtin"), []byte("kernel/crypto/aes_generic.ko\nkernel/crypto/sha256_generic.ko\n"), 0o644)
	builtinInfo := "aes_generic.alias=crypto-aes\x00aes_generic.alias=aes\x00sha256_generic.alias=crypto-sha256\x00sha256_generic.alias=sha256\x00"
	os.WriteFile(filepath.Join(mod, "modules.builtin.modinfo"), []byte(builtinInfo), 0o644)
	os.WriteFile(filepath.Join(root, "init"), []byte("#!/bin/sh\n"), 0o755)

	const load = "crypto-xts(aes)\ncrypto-xts\ncrypto-ecb(aes)\ncrypto-ecb\ncrypto-aes\nfs-ext4\n"
	m, err := ParseManifestString("format = 2\nkernel = "+ver+"\n[modules]\n+dir:kernel\n[load]\n"+load+"[files]\n/init = init\n", root)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.Load, strings.Fields(load)) || !strings.Contains(m.String(), "\n[load]\n"+load) {
		t.Fatalf("[load] read as %q, written as\n%s", m.Load, m.String())
	}
	built, err := Build(m, root)
	if err != nil {
		t.Fatal(err)
	}
	res := built.Resolution
	soft := map[string][2][]string{}
	for _, x := range res.Table {
		soft[x.Key] = [2][]string{x.SoftPre, x.SoftPost}
	}
	for key, want := range map[string][2][]string{
		"ext4":      {{"crc32c_generic"}, nil}, // an alias, served by the generic module before the CPU-specific one
		"jbd2":      {{"crc32c_generic"}, nil},
		"libcrc32c": {{"crc32c_generic"}, nil},
		"xts":       {{"ecb"}, nil},                                                      // a module key stays
		"btrfs":     {{"blake2b_generic", "sha256", "crc32c_generic"}, {"nosuch_thing"}}, // built in or unknown: as given
	} {
		if !reflect.DeepEqual(soft[key], want) {
			t.Errorf("%s softdeps %q, want %q", key, soft[key], want)
		}
	}
	// dm_mod and dm_crypt first; crypto-aes is built in, so not aesni_intel;
	// nothing calls itself crypto-xts(aes) or crypto-ecb(aes)
	if want := []string{"dm_mod", "dm_crypt", "xts", "ecb", "ext4"}; !reflect.DeepEqual(res.Load, want) {
		t.Errorf("boot list %q, want %q", res.Load, want)
	}
	if want := []string{"crypto-xts(aes)", "crypto-ecb(aes)"}; !reflect.DeepEqual(res.Unserved, want) {
		t.Errorf("unserved %q, want %q", res.Unserved, want)
	}
	var table []byte
	for _, x := range readCpio(t, built.Cpio) {
		if x.name == "lib/modules/"+ver+"/"+modtab.Name {
			table = x.data
		}
	}
	if !bytes.HasSuffix(table, []byte("\nload\tdm_mod\nload\tdm_crypt\nload\txts\nload\tecb\nload\text4\n")) {
		t.Errorf("%s does not end in the boot list:\n%s", modtab.Name, table)
	}
	if tab, err := modtab.Parse(table); err != nil || !reflect.DeepEqual(tab.Load, res.Load) {
		t.Errorf("the table does not read back: %v %+v", err, tab)
	}

	// without modules.builtin.modinfo, what is built in is known by key only:
	// crypto-aes then goes to the one module that serves it
	os.Remove(filepath.Join(mod, "modules.builtin.modinfo"))
	if r, _ := Build(m, root); !reflect.DeepEqual(r.Resolution.Load, []string{"dm_mod", "dm_crypt", "xts", "ecb", "aesni_intel", "ext4"}) {
		t.Errorf("without modules.builtin.modinfo: boot list %q", r.Resolution.Load)
	}
}
