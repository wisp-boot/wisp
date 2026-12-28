// SPDX-License-Identifier: GPL-2.0-only

package main

// What wisp-init cannot do is refused here, when the initramfs is built, and
// not found out at the next boot, where the only answer left is "halted".
// Each rule states something the init does (cmd/wisp-init) and refuses only
// what is certain to end there: a kernel hook that refuses without cause
// leaves the kernel package half-configured, and that is the worse failure.
//
//   - wisp-init hands a module file to finit_module as it is; a compressed
//     one needs a kernel that decompresses modules.
//   - The kernel has to unpack the archive: initramfs support, and zstd when
//     the archive is compressed.
//   - wisp-init finds its devices in devtmpfs.
//   - wisp-init opens LUKS through device-mapper: with a key source, dm_mod
//     and dm_crypt are in the archive or built in. (They head every boot
//     list.)
//   - The kernel asks for what it lacks through a modprobe the initramfs
//     does not have, and no device asks for a file system or a cipher. What
//     wisp-init loads besides the coldplug is the boot list, before it
//     matches any device: the names of the manifest's [load] section,
//     resolved by the build to modules of the archive (internal/initrd
//     BootList), with their dependencies and softdeps. So the driver of the
//     root file system is built in or in the boot list, and for every
//     algorithm dm-crypt allocates for the LUKS segment's cipher (cipher.go)
//     one way is complete with what is built in and what the boot list holds.
//
// The kernel's configuration is read from /boot/config-<version>, where the
// kernel package puts it, what is built in from the tree's modules.builtin,
// and under which names from its modules.builtin.modinfo. A rule whose
// source is not at hand is skipped: without modules.builtin.modinfo the
// cipher is not judged.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"wisp/internal/initrd"
	"wisp/internal/kmod"
	"wisp/internal/modtab"
)

// kernelConfigDir holds config-<version>; a variable so that a test can point it elsewhere.
var kernelConfigDir = "/boot"

// bootInputs is what the rules look at.
type bootInputs struct {
	emitted        map[string]bool   // keys of the modules in the archive
	compressed     int               // how many of them are compressed files
	builtin        map[string]bool   // keys built into the kernel; empty when the tree has no modules.builtin
	builtinAliases []string          // alias= patterns of what is built in; nil without modules.builtin.modinfo
	boot           []modtab.Module   // what wisp-init loads before the coldplug (bootClosure)
	config         map[string]string // the kernel's configuration; nil when it is not at hand
	facts          *bootFacts        // nil for a hand-written manifest
	compress       string            // how the archive is packed: none or zstd
}

// builtinServes reports whether the kernel has name built in, by key or by an
// alias of modules.builtin.modinfo.
func (in *bootInputs) builtinServes(name string) bool {
	if in.builtin[kmod.Key(name)] {
		return true
	}
	for _, p := range in.builtinAliases {
		if modtab.MatchName(p, name) {
			return true
		}
	}
	return false
}

// bootServes reports whether a module wisp-init loads before the coldplug is
// name, or has it among its aliases.
func (in *bootInputs) bootServes(name string) bool {
	for _, m := range in.boot {
		if m.Key == kmod.Key(name) {
			return true
		}
		for _, p := range m.Aliases {
			if modtab.MatchName(p, name) {
				return true
			}
		}
	}
	return false
}

// bootClosure returns the modules wisp-init loads before the coldplug, as
// its loadRec does: the boot list, and with each module its depends= and
// softdeps, as far as they are modules of the table.
func bootClosure(table []modtab.Module, load []string) []modtab.Module {
	byKey := map[string]*modtab.Module{}
	for i := range table {
		byKey[table[i].Key] = &table[i]
	}
	var out []modtab.Module
	seen := map[string]bool{}
	var walk func(key string)
	walk = func(key string) {
		m, ok := byKey[key]
		if !ok || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, *m)
		for _, list := range [][]string{m.Depends, m.SoftPre, m.SoftPost} {
			for _, d := range list {
				walk(d)
			}
		}
	}
	for _, k := range load {
		walk(k)
	}
	return out
}

// rootDrivers names, for a type the root is mounted as, the modules of which
// one must be built in. Other types are not judged.
var rootDrivers = map[string][]string{
	"ext2":  {"ext2", "ext4"},
	"ext3":  {"ext4"},
	"ext4":  {"ext4"},
	"xfs":   {"xfs"},
	"btrfs": {"btrfs"},
}

// probedAs is the type wisp-init's superblock probe gives for what the
// running system has mounted (cmd/wisp-init/fs.go): every ext file system is
// mounted as ext4.
func probedAs(fstype string) string {
	switch fstype {
	case "ext2", "ext3":
		return "ext4"
	}
	return fstype
}

// bootProblems returns why the kernel could not boot from the archive, one
// clause per reason; nil when nothing speaks against it.
func bootProblems(in bootInputs) []string {
	var why []string
	if in.config != nil {
		if in.compressed > 0 && in.config["MODULE_DECOMPRESS"] != "y" {
			why = append(why, fmt.Sprintf("%d of its modules are compressed files and the kernel does not decompress modules (CONFIG_MODULE_DECOMPRESS is not set); wisp-init hands a module to the kernel as it is", in.compressed))
		}
		if in.config["BLK_DEV_INITRD"] != "y" {
			why = append(why, "the kernel has no initramfs support (CONFIG_BLK_DEV_INITRD is not set)")
		}
		if in.compress == "zstd" && in.config["RD_ZSTD"] != "y" {
			why = append(why, "the kernel does not unpack a zstd archive (CONFIG_RD_ZSTD is not set); --compress none writes one it reads")
		}
		if in.config["DEVTMPFS"] != "y" {
			why = append(why, "the kernel has no devtmpfs (CONFIG_DEVTMPFS is not set), where wisp-init finds its devices")
		}
	}
	if in.facts == nil || len(in.builtin) == 0 {
		return why
	}
	if in.facts.key != "none" {
		for _, k := range []string{"dm_mod", "dm_crypt"} {
			if !in.emitted[k] && !in.builtin[k] {
				why = append(why, fmt.Sprintf("key=%s opens LUKS through %s, which is neither in the module selection nor built in", in.facts.key, k))
			}
		}
	}
	if drivers, known := rootDrivers[in.facts.rootFS]; known {
		alias := "fs-" + in.facts.rootFS
		builtin, boot, module := in.builtinServes(alias), in.bootServes(alias), ""
		for _, d := range drivers {
			builtin = builtin || in.builtin[d]
			boot = boot || in.bootServes(d)
			if in.emitted[d] && module == "" {
				module = d
			}
		}
		switch {
		case builtin, boot:
		case module != "":
			why = append(why, fmt.Sprintf("the root file system is %s and its driver %s is a module that is not in the boot list; wisp-init loads a file system module only from there (name %s in the manifest's [load] section)", in.facts.rootFS, module, alias))
		default:
			why = append(why, fmt.Sprintf("the root file system is %s and the kernel has no driver for it, neither built in nor in the archive", in.facts.rootFS))
		}
	}
	if in.facts.key != "none" && in.builtinAliases != nil {
		served := func(name string) bool { return in.builtinServes(name) || in.bootServes(name) }
		for _, spec := range in.facts.ciphers {
			algs, err := cipherAlgorithms(spec)
			if err != nil {
				why = append(why, fmt.Sprintf("the LUKS segment cannot be mapped: %v", err))
				continue
			}
			for _, a := range algs {
				if ok, missing := algorithmServed(a, served); !ok {
					why = append(why, fmt.Sprintf("the LUKS cipher %s needs the kernel algorithm %s, and neither the kernel nor the boot list provides %s; wisp-init loads crypto modules only from the boot list, the kernel's own request goes to a modprobe the initramfs does not have", spec, a, strings.Join(missing, ", ")))
				}
			}
		}
	}
	return why
}

// cannotBoot collects the inputs for a built archive and applies the rules.
func cannotBoot(kernel string, res *initrd.Result, facts *bootFacts, compress string) []string {
	in := inputsFor(res, kmod.Load(filepath.Join(modulesRoot, kernel)), facts, compress)
	if cfg, err := readKernelConfig(filepath.Join(kernelConfigDir, "config-"+kernel)); err == nil {
		in.config = cfg
	}
	return bootProblems(in)
}

// inputsFor collects what the rules look at from a built archive and the
// tree it was built from; the kernel's configuration is left to the caller.
func inputsFor(res *initrd.Result, tree *kmod.Tree, facts *bootFacts, compress string) bootInputs {
	in := bootInputs{emitted: map[string]bool{}, facts: facts, compress: compress,
		builtin: tree.Builtin, builtinAliases: tree.BuiltinAliases,
		boot: bootClosure(res.Resolution.Table, res.Resolution.Load)}
	for _, rp := range res.Resolution.Order {
		in.emitted[kmod.Key(rp)] = true
		if !strings.HasSuffix(rp, ".ko") {
			in.compressed++
		}
	}
	return in
}

// readKernelConfig reads the CONFIG_ lines of a kernel configuration file,
// keys without the prefix.
func readKernelConfig(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.HasPrefix(k, "CONFIG_") {
			cfg[strings.TrimPrefix(k, "CONFIG_")] = v
		}
	}
	return cfg, sc.Err()
}
