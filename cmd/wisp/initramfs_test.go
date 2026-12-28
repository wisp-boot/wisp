// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"wisp/internal/initrd"
)

func TestLeftoverHook(t *testing.T) {
	cmd := func(args ...string) []byte {
		var b []byte
		for _, a := range args {
			b = append(append(b, a...), 0)
		}
		return b
	}
	beside := func(want string) func(string) bool { return func(p string) bool { return p == want } }
	never := func(string) bool { return false }

	for _, c := range []struct {
		name    string
		cmdline []byte
		self    func(string) bool
		want    string
	}{
		{"the hook as run-parts starts it", cmd("/bin/sh", "-e", "/etc/kernel/postinst.d/initramfs-tools", "7.0.0-44-generic", "/boot/vmlinuz-7.0.0-44-generic"),
			beside("/etc/kernel/postinst.d/wisp"), "/etc/kernel/postinst.d/initramfs-tools"},
		{"the removal hook", cmd("/bin/sh", "-e", "/etc/kernel/postrm.d/initramfs-tools", "6.8.0-151-generic"),
			beside("/etc/kernel/postrm.d/wisp"), "/etc/kernel/postrm.d/initramfs-tools"},
		{"another root", cmd("/bin/sh", "/target/etc/kernel/postinst.d/initramfs-tools", "7.0.0-44-generic"),
			beside("/target/etc/kernel/postinst.d/wisp"), "/target/etc/kernel/postinst.d/initramfs-tools"},
		{"no wisp hook beside it: build as before", cmd("/bin/sh", "-e", "/etc/kernel/postinst.d/initramfs-tools", "7.0.0-44-generic"), never, ""},
		{"the wisp hook is in the other directory only", cmd("/bin/sh", "-e", "/etc/kernel/postinst.d/initramfs-tools", "7.0.0-44-generic"),
			beside("/etc/kernel/postrm.d/wisp"), ""},
		{"a shell", cmd("bash"), beside("/etc/kernel/postinst.d/wisp"), ""},
		{"a maintainer script", cmd("/bin/sh", "/var/lib/dpkg/info/cryptsetup-initramfs.postinst", "configure", "2:2.7.0"), beside("/etc/kernel/postinst.d/wisp"), ""},
		{"a hook of that name somewhere else", cmd("/bin/sh", "/etc/initramfs/post-update.d/initramfs-tools"), func(string) bool { return true }, ""},
		{"a relative path is not trusted", cmd("/bin/sh", "kernel/postinst.d/initramfs-tools"), func(string) bool { return true }, ""},
		{"the version argument is not a path", cmd("/bin/sh", "-e", "/usr/bin/other", "initramfs-tools"), func(string) bool { return true }, ""},
		{"an empty command line", nil, func(string) bool { return true }, ""},
	} {
		if got := leftoverHook(c.cmdline, c.self); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestForeignImage(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cpio := func(names ...string) []byte {
		var es []initrd.Entry
		for _, n := range names {
			es = append(es, initrd.Entry{Name: n, Mode: 0o100644, Data: []byte("x")})
		}
		return initrd.WriteCpio(es, 0)
	}
	zst := func(b []byte) []byte {
		z, err := initrd.CompressZstd(b)
		if err != nil {
			t.Fatal(err)
		}
		return z
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(cpio("init", "scripts/local"))
	w.Close()
	early := cpio("kernel/x86/microcode/GenuineIntel.bin")
	cases := []struct {
		name, path string
		foreign    bool
	}{
		{"wisp, zstd", put("wisp", append(append([]byte(nil), early...), zst(cpio("init", "etc/wisp/wisp.conf"))...)), false},
		{"wisp, module table only", put("table", cpio("init", "lib/modules/9.9.9-test/modules.wisp")), false},
		{"initramfs-tools, zstd", put("itz", append(append([]byte(nil), early...), zst(cpio("init", "scripts/local", "conf/initramfs.conf"))...)), true},
		{"initramfs-tools, gzip", put("itg", gz.Bytes()), true},
		{"missing", filepath.Join(dir, "absent"), false},
		{"unreadable", put("junk", []byte("not an initramfs")), false},
	}
	for _, c := range cases {
		if got := foreignImage(c.path, "9.9.9-test") != ""; got != c.foreign {
			t.Errorf("%s: foreign = %v, want %v", c.name, got, c.foreign)
		}
	}
}
