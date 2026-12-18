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
//     and dm_crypt are in the archive or built in.
//   - wisp-init loads no file system module: none has an alias a device
//     could match, and the kernel's own request for one goes to a modprobe the
//     initramfs does not have. The driver of the root file system has to be
//     built in.
//
// The kernel's configuration is read from /boot/config-<version>, where the
// kernel package puts it, and what is built in from the tree's
// modules.builtin. A rule whose source is not at hand is skipped.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"wisp/internal/initrd"
	"wisp/internal/kmod"
)

// kernelConfigDir holds config-<version>; a variable so that a test can point it elsewhere.
var kernelConfigDir = "/boot"

// bootInputs is what the rules look at.
type bootInputs struct {
	emitted    map[string]bool   // keys of the modules in the archive
	compressed int               // how many of them are compressed files
	builtin    map[string]bool   // keys built into the kernel; empty when the tree has no modules.builtin
	config     map[string]string // the kernel's configuration; nil when it is not at hand
	facts      *bootFacts        // nil for a hand-written manifest
	compress   string            // how the archive is packed: none or zstd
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
		there, module := false, ""
		for _, d := range drivers {
			if in.builtin[d] {
				there = true
			}
			if in.emitted[d] && module == "" {
				module = d
			}
		}
		switch {
		case there:
		case module != "":
			why = append(why, fmt.Sprintf("the root file system is %s and %s is a module of this kernel; wisp-init loads no file system module, the driver has to be built in", in.facts.rootFS, module))
		default:
			why = append(why, fmt.Sprintf("the root file system is %s and the kernel has no driver for it built in", in.facts.rootFS))
		}
	}
	return why
}

// cannotBoot collects the inputs for a built archive and applies the rules.
func cannotBoot(kernel string, res *initrd.Result, facts *bootFacts, compress string) []string {
	in := bootInputs{emitted: map[string]bool{}, facts: facts, compress: compress}
	for _, rp := range res.Resolution.Order {
		in.emitted[kmod.Key(rp)] = true
		if !strings.HasSuffix(rp, ".ko") {
			in.compressed++
		}
	}
	in.builtin = kmod.Load(filepath.Join(modulesRoot, kernel)).Builtin
	if cfg, err := readKernelConfig(filepath.Join(kernelConfigDir, "config-"+kernel)); err == nil {
		in.config = cfg
	}
	return bootProblems(in)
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
