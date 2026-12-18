// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"strings"
	"testing"

	"wisp/internal/initrd"
)

// image is an archive as "wisp build" lays it out, as entries.
func checkTestImage(over map[string]string, drop ...string) []initrd.Entry {
	files := map[string]string{
		"init":                                "wisp-init 0.5.0",
		"etc/wisp/wisp.conf":                  "# generated\nkey = passphrase\nluks.uuid = 1111\nluks.name = dm_crypt-0\nroot = /dev/mapper/vg-root\nkeymap = de\n",
		"etc/wisp/keymap.bin":                 "de",
		"etc/wisp/luks.tab":                   "wisp-luks 1\nheader\taaaa\n",
		"etc/wisp/lvm.tab":                    "name vg-root\n0 100 linear @crypt@ 2048\n",
		"lib/modules/9.9.9-test/modules.wisp": "table",
		"lib/modules/9.9.9-test/kernel/a.ko":  "a",
		"lib/firmware/x.bin":                  "x",
	}
	for k, v := range over {
		files[k] = v
	}
	for _, k := range drop {
		delete(files, k)
	}
	var out []initrd.Entry
	for k, v := range files {
		out = append(out, initrd.Entry{Name: k, Mode: 0o100644, Data: []byte(v)})
	}
	return out
}

func TestCompareImages(t *testing.T) {
	cur := checkTestImage(nil)
	for _, c := range []struct {
		name     string
		old      []initrd.Entry
		early    bool
		problems []string // a fragment of each, in order
		stale    []string
	}{
		{"a keyslot was added", checkTestImage(map[string]string{"etc/wisp/luks.tab": "wisp-luks 1\nheader\tbbbb\n"}), false,
			[]string{"the LUKS header changed"}, nil},
		{"the root volume was extended", checkTestImage(map[string]string{"etc/wisp/lvm.tab": "name vg-root\n0 50 linear @crypt@ 2048\n"}), false,
			[]string{"the root volume's table changed"}, nil},
		{"built for another root", checkTestImage(map[string]string{"etc/wisp/wisp.conf": "key = passphrase\nluks.uuid = 2222\nluks.name = dm_crypt-0\nroot = /dev/mapper/other\nkeymap = de\n"}), false,
			[]string{"differs in luks.uuid, root"}, nil},
		{"the keyboard layout changed", checkTestImage(map[string]string{
			"etc/wisp/wisp.conf":  "# generated\nkey = passphrase\nluks.uuid = 1111\nluks.name = dm_crypt-0\nroot = /dev/mapper/vg-root\nkeymap = us\n",
			"etc/wisp/keymap.bin": "us"}), false,
			nil, []string{"the keymap"}},
		{"a key provider's sealed blob changed", append(checkTestImage(nil), initrd.Entry{Name: "etc/wisp/key/tpm/blob", Mode: 0o100644, Data: []byte("old")}), false,
			[]string{"the key provider's configuration changed"}, nil},
		{"firmware, a module and the microcode are newer", checkTestImage(map[string]string{"lib/firmware/x.bin": "old", "lib/modules/9.9.9-test/kernel/a.ko": "old"}), true,
			nil, []string{"1 module entries", "1 firmware entries", "the microcode"}},
		{"an image of a wisp that wrote no LUKS table", checkTestImage(map[string]string{"init": "wisp-init 0.2.0"}, "etc/wisp/luks.tab"), false,
			nil, []string{"/init (another wisp version", "etc/wisp/luks.tab"}},
		{"the same entries under other time stamps", checkTestImage(nil), false,
			nil, []string{"the archive's metadata"}},
		{"only a comment of the configuration differs", checkTestImage(map[string]string{"etc/wisp/wisp.conf": "key = passphrase\nluks.uuid = 1111\nluks.name = dm_crypt-0\nroot = /dev/mapper/vg-root\nkeymap = de\n"}), false,
			nil, []string{"etc/wisp/wisp.conf"}},
	} {
		d := compareImages(c.old, cur, c.early)
		check := func(what string, got, want []string) {
			if len(got) != len(want) {
				t.Errorf("%s: %s %q, want %d of them", c.name, what, got, len(want))
				return
			}
			for i := range got {
				if !strings.Contains(got[i], want[i]) {
					t.Errorf("%s: %s %d is %q, want it to contain %q", c.name, what, i, got[i], want[i])
				}
			}
		}
		check("problems", d.problems, c.problems)
		check("stale", d.stale, c.stale)
	}
}

func TestCompareImagesListsManyOtherEntriesShort(t *testing.T) {
	old := checkTestImage(nil)
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		old = append(old, initrd.Entry{Name: "opt/" + n, Mode: 0o100644})
	}
	d := compareImages(old, checkTestImage(nil), false)
	if len(d.names) != 6 || len(d.stale) != 5 || d.stale[4] != "2 more entries" {
		t.Errorf("names %q, stale %q", d.names, d.stale)
	}
}

func TestIsWisp(t *testing.T) {
	if !isWisp(checkTestImage(nil), "9.9.9-test") {
		t.Error("an archive with the module table and the configuration is not taken for wisp's")
	}
	if !isWisp(checkTestImage(nil, "etc/wisp/wisp.conf"), "9.9.9-test") {
		t.Error("an archive from a hand-written manifest (no wisp.conf) is not taken for wisp's")
	}
	foreign := []initrd.Entry{{Name: "init", Mode: 0o100755}, {Name: "scripts/local", Mode: 0o100644}, {Name: "usr/lib/modules/9.9.9-test/modules.dep"}}
	if isWisp(foreign, "9.9.9-test") {
		t.Error("an initramfs-tools archive is taken for wisp's")
	}
}

func TestReportLines(t *testing.T) {
	var b bytes.Buffer
	r := &report{w: &b}
	r.line(lvlOK, "9.9.9-test", "%s is what a build gives now", "/boot/initrd.img-9.9.9-test")
	r.line(lvlStale, "9.9.9-test", "older")
	r.line(lvlProblem, "dpkg", "linux-image-9.9.9-test is half-configured")
	want := "9.9.9-test: ok: /boot/initrd.img-9.9.9-test is what a build gives now\n9.9.9-test: stale: older\ndpkg: problem: linux-image-9.9.9-test is half-configured\n"
	if b.String() != want || r.problems != 1 {
		t.Errorf("%d problem(s), lines:\n%s", r.problems, b.String())
	}
	b.Reset()
	r = &report{w: &b, journal: true}
	r.line(lvlNote, "wisp", "no kernel")
	r.line(lvlProblem, "9.9.9-test", "no initramfs")
	if b.String() != "<5>wisp: note: no kernel\n<3>9.9.9-test: problem: no initramfs\n" {
		t.Errorf("journal lines:\n%s", b.String())
	}
}
