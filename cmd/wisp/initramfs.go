// SPDX-License-Identifier: GPL-2.0-only

package main

// The initramfs-tools compatible surface: the update-initramfs facade that
// other packages call, and the kernel maintainer hooks.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"wisp/internal/initrd"
)

// leftoverHook recognises the caller of update-initramfs as a kernel hook of
// initramfs-tools and returns its path, or "".
//
// Installing wisp removes initramfs-tools without purging it, so its hooks
// under /etc/kernel/postinst.d and postrm.d stay: they are configuration
// files. Each does nothing unless an update-initramfs is installed, and one
// is, this binary. A kernel installation therefore built every initramfs
// twice, once through that hook and once through wisp's own, which sorts
// after it. Called from such a hook, update-initramfs leaves the work to
// wisp's hook, provided that hook is there: the same directory holds a
// "wisp" that is this binary (self tells). In every other case it works as
// before, so the doubt is resolved towards building twice, never towards
// not building. parentCmdline is /proc/<parent>/cmdline.
func leftoverHook(parentCmdline []byte, self func(path string) bool) string {
	for _, arg := range bytes.Split(parentCmdline, []byte{0}) {
		p := string(arg)
		if filepath.Base(p) != "initramfs-tools" {
			continue
		}
		dir := filepath.Dir(p)
		if !strings.HasSuffix(dir, "/kernel/postinst.d") && !strings.HasSuffix(dir, "/kernel/postrm.d") {
			continue
		}
		if self(filepath.Join(dir, "wisp")) {
			return p
		}
	}
	return ""
}

// calledFromLeftoverHook applies leftoverHook to the process that started this one.
func calledFromLeftoverHook() string {
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", os.Getppid()))
	if err != nil {
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	me, err := os.Stat(exe)
	if err != nil {
		return ""
	}
	return leftoverHook(cmdline, func(path string) bool {
		fi, err := os.Stat(path)
		return err == nil && os.SameFile(me, fi)
	})
}

func updateInitramfs(args []string) int {
	mode, kver, bootDir := "", "", "/boot"
	verbose := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch a {
		case "-c", "-u", "-d":
			mode = a
		case "-k":
			kver = next()
		case "-b":
			bootDir = next()
		case "-v":
			verbose = true
		case "-t":
		case "-h", "--help":
			fmt.Fprintln(os.Stderr, "usage: update-initramfs -c|-u|-d [-k <version>|all] [-b <bootdir>] [-v]")
			return 0
		default:
			if strings.HasPrefix(a, "-k") && len(a) > 2 {
				kver = a[2:]
				continue
			}
			return die("update-initramfs: unknown option %s", a)
		}
	}
	if mode == "" {
		return die("update-initramfs: one of -c, -u or -d is required")
	}
	var versions []string
	switch kver {
	case "all":
		versions = installedKernels(bootDir)
	case "":
		ks := installedKernels(bootDir)
		if len(ks) == 0 {
			return die("update-initramfs: no kernel found in %s", bootDir)
		}
		versions = ks[len(ks)-1:]
	default:
		versions = []string{kver}
	}
	rc := 0
	for _, v := range versions {
		out := filepath.Join(bootDir, "initrd.img-"+v)
		if mode == "-d" {
			if err := os.Remove(out); err != nil && !os.IsNotExist(err) {
				rc = die("update-initramfs: %v", err)
			} else if verbose {
				fmt.Fprintf(os.Stderr, "removed %s\n", out)
			}
			continue
		}
		if mode == "-u" {
			if why := foreignImage(out, v); why != "" {
				fmt.Fprintf(os.Stderr, "update-initramfs: %s %s; left as it is (update-initramfs -c -k %s replaces it)\n", out, why, v)
				continue
			}
		}
		bargs := []string{"-k", v, "-o", out}
		if verbose {
			bargs = append(bargs, "-v")
		}
		if r := cmdBuild(bargs); r != 0 {
			rc = r
		}
	}
	return rc
}

// foreignImage says why update-initramfs -u leaves an image as it is:
// another generator made it. That image is the way back when wisp does not
// boot the machine (the first installation builds the running kernel's
// only), and initramfs-tools' -u, too, updates only what it made. "" for an
// image wisp built, for a missing one (a kernel without an initramfs cannot
// boot an encrypted root), and for one that cannot be read as an initramfs
// (a build of wisp's that power loss cut short is better replaced).
func foreignImage(path, kernel string) string {
	img, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	_, main, err := initrd.Split(img)
	if errors.Is(err, initrd.ErrForeign) {
		return "was made by another generator"
	}
	if err != nil {
		return ""
	}
	entries, _, err := initrd.ReadCpio(main)
	if err != nil || isWisp(entries, kernel) {
		return ""
	}
	return "was made by another generator"
}

// kernelHook mirrors the initramfs-tools hook contract: $1 is the version,
// $2 optionally the kernel image path (its directory receives the initrd);
// INITRD=No means the kernel needs none; DEB_MAINT_PARAMS filters the
// maintainer script phase.
func kernelHook(phase string, args []string) int {
	if len(args) == 0 || args[0] == "" {
		fmt.Fprintln(os.Stderr, "wisp: kernel hook called without a version")
		return 2
	}
	version := args[0]
	if os.Getenv("INITRD") == "No" {
		return 0
	}
	if p := os.Getenv("DEB_MAINT_PARAMS"); p != "" {
		want := "configure"
		if phase == "postrm" {
			want = "remove"
		}
		if !strings.HasPrefix(strings.Trim(strings.Fields(p)[0], "'\""), want) {
			return 0
		}
	}
	bootDir := "/boot"
	if len(args) > 1 && args[1] != "" {
		bootDir = filepath.Dir(args[1])
	}
	if phase == "postrm" {
		return updateInitramfs([]string{"-d", "-k", version, "-b", bootDir})
	}
	return updateInitramfs([]string{"-c", "-k", version, "-b", bootDir})
}
