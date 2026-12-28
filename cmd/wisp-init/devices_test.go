// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// fakeDM writes /sys/class/block/<node> as the kernel shows a dm device.
func fakeDM(t *testing.T, classBlock, node, name, dev string) {
	t.Helper()
	d := filepath.Join(classBlock, node)
	if err := os.MkdirAll(filepath.Join(d, "dm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if name != "" {
		os.WriteFile(filepath.Join(d, "dm", "name"), []byte(name+"\n"), 0o644)
	}
	os.WriteFile(filepath.Join(d, "dev"), []byte(dev+"\n"), 0o644)
}

func TestDMDevices(t *testing.T) {
	sys := t.TempDir()
	fakeDM(t, sys, "dm-1", "vg-root", "252:1")
	fakeDM(t, sys, "dm-0", "cryptroot", "252:0")
	fakeDM(t, sys, "dm-2", "", "252:2")           // no name: skipped
	fakeDM(t, sys, "dm-3", "../etc", "252:3")     // not a file name: skipped
	os.MkdirAll(filepath.Join(sys, "sda"), 0o755) // not dm
	got := dmDevices(sys)
	want := []dmDevice{{"dm-0", "cryptroot", 252, 0}, {"dm-1", "vg-root", 252, 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dmDevices = %+v, want %+v", got, want)
	}
}

func TestMapperLink(t *testing.T) {
	dev := t.TempDir()
	// devtmpfs made the node; the link points at it as udev's would
	os.WriteFile(filepath.Join(dev, "dm-0"), nil, 0o600)
	d := dmDevice{"dm-0", "cryptroot", 252, 0}
	if err := mapperLink(dev, d); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(filepath.Join(dev, "mapper", "cryptroot")); err != nil || target != "../dm-0" {
		t.Fatalf("link = %q, %v; want ../dm-0", target, err)
	}
	// an existing entry stays, and a second call is no error
	os.WriteFile(filepath.Join(dev, "dm-1"), nil, 0o600)
	os.WriteFile(filepath.Join(dev, "mapper", "vg-root"), []byte("x"), 0o600)
	if err := mapperLink(dev, dmDevice{"dm-1", "vg-root", 252, 1}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Join(dev, "mapper", "vg-root")); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("existing entry replaced: %v %v", fi, err)
	}
	if err := mapperLink(dev, d); err != nil {
		t.Fatalf("second call: %v", err)
	}
}

func TestWriteUdevRecord(t *testing.T) {
	data := filepath.Join(t.TempDir(), "udev", "data")
	d := dmDevice{"dm-0", "cryptroot", 252, 0}
	if err := writeUdevRecord(data, d); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(data, "b252:0"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "E:DM_UDEV_PRIMARY_SOURCE_FLAG=1\nE:DM_UDEV_RULES_VSN=2\n" {
		t.Fatalf("record = %q", b)
	}
	// a record udev wrote is not replaced
	os.WriteFile(filepath.Join(data, "b252:1"), []byte("E:X=1\n"), 0o644)
	if err := writeUdevRecord(data, dmDevice{"dm-1", "vg-root", 252, 1}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(data, "b252:1")); string(b) != "E:X=1\n" {
		t.Fatalf("existing record replaced: %q", b)
	}
}
