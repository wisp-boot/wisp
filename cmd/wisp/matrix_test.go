// SPDX-License-Identifier: GPL-2.0-only

package main

// The kernel matrix: the default module selection, resolved and built against
// a module tree as a kernel package ships it, away from the machine the
// kernel will run on. One run is one tree. tools/matrix.sh (make matrix)
// fetches the kernel packages of Ubuntu's releases, unpacks them and runs
// this test on every tree, without and with linux-modules-extra.
//
// Opt-in through the environment:
//
//	WISP_MATRIX_TREE    <root>/lib/modules/<version> of an unpacked package
//	WISP_MATRIX_CONFIG  the kernel's configuration file (optional)
//	WISP_MATRIX_INIT    the file placed as /init (optional, a stand-in otherwise)
//	WISP_MATRIX_REPORT  a file that receives one summary line (optional)
//
// What a tree has to satisfy:
//
//   - The default selection resolves with nothing missing. A module that a
//     directory selector takes in and the tree cannot load is left out
//     (internal/initrd/resolve.go) and named in the summary; before that rule
//     one such module failed the build of every kernel that shipped it.
//   - What the way to an encrypted root on common hardware needs is in the
//     archive or built into the kernel.
//   - The rules by which wisp build refuses a kernel that could not boot from
//     its initramfs (preflight.go) find nothing for the layout of the
//     distributions' encrypted installations, LUKS2 with aes-xts-plain64 and
//     ext4: the kernel decompresses its modules, unpacks a zstd archive and
//     has devtmpfs, dm_mod and dm_crypt are at hand, and the driver of ext4
//     and the algorithms of the cipher are built in or in the boot list.
//   - The drivers of xfs and btrfs are built in or in the archive.
//   - No GPU driver can load before the root file system is mounted: a module
//     under kernel/drivers/gpu that the archive holds as a dependency has no
//     alias patterns in its module table (internal/initrd/resolve.go).
//   - Two builds give the same bytes.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wisp/internal/initrd"
	"wisp/internal/kmod"
	"wisp/internal/modtab"
)

// matrixNeeds: the modules without which the usual ways to the root file
// system end: device-mapper and dm-crypt, the disks (NVMe, AHCI, virtio), USB
// and the keyboard for the passphrase, ext4, xfs and btrfs, and the XTS and
// AES code.
var matrixNeeds = []string{"dm_mod", "dm_crypt", "nvme", "nvme_core", "ahci", "sd_mod", "virtio_blk", "virtio_scsi",
	"virtio_pci", "xhci_pci", "xhci_hcd", "usbhid", "hid_generic", "usb_storage", "uas", "ext4", "xfs", "btrfs", "xts", "aesni_intel",
	"atkbd", "i8042"}

// matrixFacts is the layout the matrix stands for: the encrypted
// installation of Ubuntu and Debian, LUKS2 with aes-xts-plain64 opened with a
// passphrase, ext4 on a logical volume.
var matrixFacts = bootFacts{key: "passphrase", rootFS: "ext4", volumes: true, ciphers: []string{"aes-xts-plain64"}}

func TestMatrix(t *testing.T) {
	dir := os.Getenv("WISP_MATRIX_TREE")
	if dir == "" {
		t.Skip("kernel matrix: set WISP_MATRIX_TREE to an unpacked <root>/lib/modules/<version> (make matrix does)")
	}
	kernel := filepath.Base(filepath.Clean(dir))
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("no module tree at %s", dir)
	}
	tree := kmod.Load(dir)
	if len(tree.Index) == 0 {
		t.Fatalf("%s holds no modules", dir)
	}
	res, err := initrd.Resolve(defaultModules, tree)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Missing) > 0 {
		t.Errorf("the default selection names what this tree neither holds nor has built in: %s", strings.Join(res.Missing, ", "))
	}
	// the archive, twice, with the boot list the builder writes for the
	// layout the matrix stands for (build.go)
	stage := t.TempDir()
	init := os.Getenv("WISP_MATRIX_INIT")
	if init == "" {
		init = filepath.Join(stage, "init")
		if err := os.WriteFile(init, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	load, err := cipherLoad(matrixFacts.ciphers)
	if err != nil {
		t.Fatal(err)
	}
	m := &initrd.Manifest{Kernel: kernel, Dir: stage, Modules: defaultModules, Load: append(load, "fs-"+matrixFacts.rootFS),
		Firmware: "modules", Files: []initrd.FileSpec{{Archive: "/init", Source: init}}}
	a, err := initrd.Build(m, dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := initrd.Build(m, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Cpio, b.Cpio) {
		t.Errorf("two builds of the same tree differ (%s and %s)", a.SHA256(), b.SHA256())
	}

	// the builder's own rules (preflight.go), with the archive packed with
	// zstd. With the configuration the package ships they include that the
	// kernel decompresses its modules and unpacks the archive.
	in := inputsFor(a, tree, &matrixFacts, "zstd")
	if p := os.Getenv("WISP_MATRIX_CONFIG"); p != "" {
		cfg, err := readKernelConfig(p)
		if err != nil {
			t.Fatal(err)
		}
		in.config = cfg
	}
	for _, why := range bootProblems(in) {
		t.Errorf("wisp build would refuse this kernel: %s", why)
	}
	for _, k := range matrixNeeds {
		if in.emitted[k] || tree.Builtin[k] {
			continue
		}
		if _, there := tree.Index[k]; there {
			t.Errorf("%s is in the tree but not in the archive", k)
		} else {
			t.Errorf("%s is neither a module of this tree nor built in", k)
		}
	}

	var gpu int
	if entries, _, err := initrd.ReadCpio(a.Cpio); err != nil {
		t.Fatal(err)
	} else {
		var table *modtab.Table
		for _, e := range entries {
			if e.Name == "lib/modules/"+kernel+"/"+modtab.Name {
				if table, err = modtab.Parse(e.Data); err != nil {
					t.Fatal(err)
				}
			}
		}
		if table == nil {
			t.Fatalf("the archive has no %s", modtab.Name)
		}
		for _, m := range table.Modules {
			if strings.HasPrefix(m.Path, "kernel/drivers/gpu/") {
				gpu++
				if len(m.Aliases) > 0 {
					t.Errorf("%s would load for a device before the root file system is mounted (alias %s)", m.Path, m.Aliases[0])
				}
			}
		}
	}

	var left []string
	for _, s := range a.Resolution.Skipped {
		left = append(left, s.Path+" needs "+strings.Join(s.Lacks, ", "))
	}
	summary := fmt.Sprintf("%d of %d modules (%d only as dependencies, %d of them GPU)", len(res.Order), len(tree.Index), len(res.Pulled), gpu)
	summary += ", boot list " + strings.Join(a.Resolution.Load, " ")
	if len(left) > 0 {
		summary += fmt.Sprintf(", %d left out (%s)", len(left), strings.Join(left, "; "))
	}
	summary += fmt.Sprintf(", cpio %d MB, sha256 %.16s", (len(a.Cpio)+500000)/1000000, a.SHA256())
	t.Logf("%s: %s", kernel, summary)
	if p := os.Getenv("WISP_MATRIX_REPORT"); p != "" {
		if err := os.WriteFile(p, []byte(summary+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
