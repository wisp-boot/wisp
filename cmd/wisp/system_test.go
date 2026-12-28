// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadCrypttab(t *testing.T) {
	p := filepath.Join(t.TempDir(), "crypttab")
	os.WriteFile(p, []byte("# comment\ndm_crypt-0 UUID=4d7e2b1c-8394-4943-8b24-0c7c1e7c9d07 none luks\nswap /dev/sda3 /dev/urandom swap,cipher=aes-xts-plain64\n"), 0o644)
	es, err := readCrypttab(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 || es[0].target != "dm_crypt-0" || es[0].options != "luks" || es[1].options != "swap,cipher=aes-xts-plain64" {
		t.Fatalf("%+v", es)
	}
	u, err := luksUUIDOf(es[0].source)
	if err != nil || u != "4d7e2b1c-8394-4943-8b24-0c7c1e7c9d07" {
		t.Fatalf("%q %v", u, err)
	}
	if u, _ := luksUUIDOf("/dev/disk/by-uuid/ABCD-1"); u != "abcd-1" {
		t.Fatalf("%q", u)
	}
}

func TestReadBlacklist(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.conf"), []byte("# comment\nblacklist nouveau\nblacklist snd-pcsp\noptions i915 foo=1\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.conf"), []byte("blacklist nouveau\nblacklist  \n"), 0o644)
	os.WriteFile(filepath.Join(dir, "ignored.txt"), []byte("blacklist nvme\n"), 0o644)
	got := readBlacklist(dir)
	if len(got) != 2 || got[0] != "nouveau" || got[1] != "snd_pcsp" {
		t.Fatalf("%v", got)
	}
}

func TestReadBlacklistDirectories(t *testing.T) {
	root := t.TempDir()
	etc, lib, usr := filepath.Join(root, "etc"), filepath.Join(root, "lib"), filepath.Join(root, "usr", "lib")
	for _, d := range []string{etc, lib, usr} {
		os.MkdirAll(d, 0o755)
	}
	put := func(dir, name, s string) { os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644) }
	put(lib, "blacklist_linux.conf", "blacklist iTCO_wdt\nblacklist sp5100-tco\n") // the kernel package's
	put(lib, "fbdev-blacklist.conf", "blacklist vga16fb\n")
	put(etc, "fbdev-blacklist.conf", "")                     // the administrator masks it
	put(usr, "blacklist_linux.conf", "blacklist shadowed\n") // a later directory, same name
	put(usr, "nvidia.conf", "blacklist nouveau\n")
	put(usr, ".hidden.conf", "blacklist hidden\n")
	os.MkdirAll(filepath.Join(usr, "dir.conf"), 0o755)
	got := readBlacklist(etc, filepath.Join(root, "usr", "local", "lib"), lib, usr)
	want := []string{"iTCO_wdt", "nouveau", "sp5100_tco"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("readBlacklist = %v, want %v", got, want)
	}
}

func TestRootMount(t *testing.T) {
	const ext4 = `26 1 253:1 / / rw,relatime shared:1 - ext4 /dev/mapper/ubuntu--vg-ubuntu--lv rw
31 26 0:24 / /proc rw - proc proc rw
`
	m, err := rootMountFrom(strings.NewReader(ext4))
	if err != nil || m.source != "/dev/mapper/ubuntu--vg-ubuntu--lv" || m.fstype != "ext4" || m.fsroot != "/" {
		t.Fatalf("%+v %v", m, err)
	}
	if err := checkRootMount(m); err != nil {
		t.Fatalf("ext4 rejected: %v", err)
	}

	// Ubuntu's btrfs installation: the root is the subvolume @.
	const subvol = `29 1 0:26 /@ / rw,relatime shared:1 - btrfs /dev/mapper/dm_crypt-0 rw,ssd,subvolid=256,subvol=/@
`
	m, err = rootMountFrom(strings.NewReader(subvol))
	if err != nil || m.fstype != "btrfs" || m.fsroot != "/@" {
		t.Fatalf("%+v %v", m, err)
	}
	if err := checkRootMount(m); err == nil || !strings.Contains(err.Error(), "subvolume /@") {
		t.Fatalf("a btrfs subvolume root was accepted: %v", err)
	}

	// btrfs mounted at the top of the file system is what wisp-init gets too.
	const top = `29 1 0:26 / / rw - btrfs /dev/sda2 rw,subvolid=5,subvol=/
`
	m, _ = rootMountFrom(strings.NewReader(top))
	if err := checkRootMount(m); err != nil {
		t.Fatalf("top-level btrfs rejected: %v", err)
	}

	// optional fields before the separator; a later mount on / covers the earlier one
	const stacked = `20 1 8:1 / / rw - ext4 /dev/sda1 rw
40 20 8:2 / / rw master:1 shared:2 - xfs /dev/sda2 rw
`
	m, _ = rootMountFrom(strings.NewReader(stacked))
	if m.source != "/dev/sda2" || m.fstype != "xfs" {
		t.Fatalf("%+v", m)
	}
	if _, err := rootMountFrom(strings.NewReader("31 26 0:24 / /proc rw - proc proc rw\n")); err == nil {
		t.Fatal("no root mount, no error")
	}
}

func TestKindFrom(t *testing.T) {
	for _, c := range []struct{ name, uuid, table, want, errHas string }{
		{"cryptsetup sets the UUID", "CRYPT-LUKS2-6eb40e62f79c43bcbeaf4072ffce7abd-dm_crypt-0", "", "crypt", ""},
		{"lvm2 sets the UUID", "LVM-iv3wXCsV3yUB7wsXDyWJuufKHhl2eUQk", "", "lvm", ""},
		{"a foreign UUID", "mpath-3600508b4000156d7", "", "", "neither dm-crypt nor LVM"},
		// A volume activated from a bare table (an init that set no UUID) is judged by its target.
		{"linear without UUID", "", "0 77447168 linear 252:0 2048\n", "lvm", ""},
		{"two linear segments without UUID", "", "0 100 linear 252:0 2048\n100 100 linear 252:0 4096\n", "lvm", ""},
		{"crypt without UUID", "", "0 77453312 crypt aes-xts-plain64 0000 0 253:3 32768\n", "crypt", ""},
		{"striped without UUID", "", "0 100 striped 2 128 8:1 0 8:2 0\n", "", "neither dm-crypt nor a linear volume"},
		{"mixed targets without UUID", "", "0 100 linear 252:0 0\n100 100 striped 2 128 8:1 0 8:2 0\n", "", "mixed targets"},
		{"empty table without UUID", "", "", "", "neither dm-crypt nor a linear volume"},
	} {
		got, err := kindFrom("dev", c.uuid, c.table)
		if c.errHas != "" {
			if err == nil || !strings.Contains(err.Error(), c.errHas) {
				t.Errorf("%s: error %v, want %q", c.name, err, c.errHas)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
}

// superblockImage writes a file with the superblock fields fsprobe reads.
func superblockImage(t *testing.T, fstype string, uuid [16]byte) string {
	t.Helper()
	b := make([]byte, 65536+4096)
	switch fstype {
	case "ext4":
		binary.LittleEndian.PutUint16(b[1024+0x38:], 0xEF53)
		copy(b[1024+0x68:], uuid[:])
	case "xfs":
		copy(b, "XFSB")
		copy(b[0x20:], uuid[:])
	case "btrfs":
		copy(b[65536+0x40:], "_BHRfS_M")
		copy(b[65536+0x20:], uuid[:])
	}
	p := filepath.Join(t.TempDir(), fstype+".img")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfiguredRootFS(t *testing.T) {
	u := [16]byte{0xc3, 0x32, 0xcc, 0xed, 0x65, 0x32, 0x4b, 0xcc, 0x88, 0xc0, 0x9f, 0xdd, 0x14, 0x0f, 0x49, 0x2b}
	running := &rootLayout{device: superblockImage(t, "btrfs", u), fstype: "btrfs"}
	other := superblockImage(t, "xfs", [16]byte{1})
	cases := []struct{ root, want string }{
		{other, "xfs"}, // another device: its superblock
		{"UUID=C332CCED-6532-4BCC-88C0-9FDD140F492B", "btrfs"}, // the running root by UUID
		{"UUID=00000000-0000-0000-0000-000000000000", ""},      // nothing to read: unknown
		{filepath.Join(t.TempDir(), "absent"), ""},             // absent now: unknown
		{superblockImage(t, "ext4", [16]byte{2}), "ext4"},      // ext of any version is ext4
	}
	for _, c := range cases {
		if got := configuredRootFS(c.root, running); got != c.want {
			t.Errorf("configuredRootFS(%q) = %q, want %q", c.root, got, c.want)
		}
	}
}

func TestRootContainer(t *testing.T) {
	const rootUUID = "4d7e2b1c-8394-4943-8b24-0c7c1e7c9d07"
	crypt := &dmInfo{name: "dm_crypt-0", uuid: "CRYPT-LUKS2-4d7e2b1c839449438b240c7c1e7c9d07-dm_crypt-0"}
	uuidOf := func(src string) (string, error) { return strings.ToLower(strings.TrimPrefix(src, "UUID=")), nil }
	data := crypttabEntry{target: "data", source: "UUID=11111111-2222-3333-4444-555555555555", options: "luks"}
	root := crypttabEntry{target: "dm_crypt-0", source: "UUID=" + rootUUID, options: "luks,discard"}
	// a data disk listed first is not the root's container
	if u, err := rootContainer("passphrase", []crypttabEntry{data, root}, crypt, uuidOf); err != nil || u != rootUUID {
		t.Errorf("data disk first: %q %v", u, err)
	}
	// no entry for the root: the device-mapper UUID says which container
	if u, err := rootContainer("passphrase", []crypttabEntry{data}, crypt, uuidOf); err != nil || u != rootUUID {
		t.Errorf("no root entry: %q %v", u, err)
	}
	// an entry of that name naming another container contradicts the running system
	wrong := crypttabEntry{target: "dm_crypt-0", source: data.source}
	if _, err := rootContainer("passphrase", []crypttabEntry{wrong}, crypt, uuidOf); err == nil {
		t.Error("contradicting entry: expected an error")
	}
	// a mapping without cryptsetup's UUID (set up by hand): the entry decides
	bare := &dmInfo{name: "dm_crypt-0"}
	if u, err := rootContainer("passphrase", []crypttabEntry{data, root}, bare, uuidOf); err != nil || u != rootUUID {
		t.Errorf("bare mapping: %q %v", u, err)
	}
	if _, err := rootContainer("passphrase", []crypttabEntry{data}, bare, uuidOf); err == nil {
		t.Error("bare mapping without entry: expected an error")
	}
	// the root not on dm-crypt: a LUKS entry in crypttab is no reason to unlock anything
	if _, err := rootContainer("passphrase", []crypttabEntry{data}, nil, uuidOf); err == nil {
		t.Error("plain root: expected an error")
	}
}

func TestLuksUUIDFromDM(t *testing.T) {
	for in, want := range map[string]string{
		"CRYPT-LUKS2-4d7e2b1c839449438b240c7c1e7c9d07-dm_crypt-0": "4d7e2b1c-8394-4943-8b24-0c7c1e7c9d07",
		"CRYPT-LUKS2-4D7E2B1C839449438B240C7C1E7C9D07-x":          "4d7e2b1c-8394-4943-8b24-0c7c1e7c9d07",
		"CRYPT-LUKS1-4d7e2b1c839449438b240c7c1e7c9d07-x":          "",
		"CRYPT-PLAIN-swap": "",
		"CRYPT-LUKS2-4d7e2b1c839449438b240c7c1e7c9d0z-x": "",
		"": "",
	} {
		got, ok := luksUUIDFromDM(in)
		if got != want || ok != (want != "") {
			t.Errorf("luksUUIDFromDM(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}
