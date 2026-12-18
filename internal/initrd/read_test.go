// SPDX-License-Identifier: GPL-2.0-only

package initrd

import (
	"bytes"
	"errors"
	"sort"
	"testing"
)

func readTestTree(t *testing.T) []Entry {
	t.Helper()
	tr := NewTree()
	for _, d := range []string{"proc", "sys", "lib/modules/9.9.9-test"} {
		if err := tr.AddDir(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.AddFile("/init", []byte("#!/bin/true\n"), true); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("etc/wisp/wisp.conf", []byte("key = none\n"), false); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("etc/empty", nil, false); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddFile("lib/modules/9.9.9-test/a.ko", bytes.Repeat([]byte{0xa5}, 4099), false); err != nil {
		t.Fatal(err)
	}
	if err := tr.AddSymlink("lib64", "usr/lib64"); err != nil {
		t.Fatal(err)
	}
	return tr.Entries()
}

func TestReadCpioIsTheInverseOfWriteCpio(t *testing.T) {
	want := readTestTree(t)
	sort.Slice(want, func(i, j int) bool { return want[i].Name < want[j].Name })
	arc := WriteCpio(want, 0)
	got, n, err := ReadCpio(arc)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(arc) {
		t.Errorf("length %d, the archive has %d bytes", n, len(arc))
	}
	if len(got) != len(want) {
		t.Fatalf("%d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Mode != want[i].Mode || !bytes.Equal(got[i].Data, want[i].Data) {
			t.Errorf("entry %d: %s mode %o (%d bytes), want %s mode %o (%d bytes)", i,
				got[i].Name, got[i].Mode, len(got[i].Data), want[i].Name, want[i].Mode, len(want[i].Data))
		}
	}
	// written again, the same bytes
	if !bytes.Equal(WriteCpio(got, 0), arc) {
		t.Error("the entries read back do not write the same archive")
	}
}

func TestReadCpioRefusesWhatIsCutShort(t *testing.T) {
	arc := WriteCpio(readTestTree(t), 0)
	// every cut that removes at least the trailer's name must fail, none may panic
	for cut := 0; cut < len(arc)-12; cut += 7 {
		if _, _, err := ReadCpio(arc[:cut]); err == nil {
			t.Fatalf("an archive cut at byte %d of %d was read without an error", cut, len(arc))
		}
	}
	bad := append([]byte(nil), arc...)
	copy(bad[6+8*6:], "zzzzzzzz") // the size field of the first header
	if _, _, err := ReadCpio(bad); err == nil {
		t.Error("a header with a size that is not hexadecimal was accepted")
	}
	huge := append([]byte(nil), arc...)
	copy(huge[6+8*6:], "ffffffff")
	if _, _, err := ReadCpio(huge); err == nil {
		t.Error("an entry larger than the archive was accepted")
	}
}

func TestSplit(t *testing.T) {
	main := WriteCpio(readTestTree(t), 0)
	etr := NewTree()
	if err := etr.AddFile("kernel/x86/microcode/GenuineIntel.bin", bytes.Repeat([]byte{7}, 1001), false); err != nil {
		t.Fatal(err)
	}
	early := WriteCpio(etr.Entries(), 0)
	z, err := CompressZstd(main)
	if err != nil {
		t.Fatal(err)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for _, c := range []struct {
		name      string
		img       []byte
		wantEarly []byte
	}{
		{"as wisp build writes it", cat(early, z), early},
		{"without microcode", z, nil},
		{"stored (--compress none)", main, nil},
		{"microcode and a stored archive", cat(early, main), early},
		{"padded to a block between the archives", cat(early, make([]byte, 512-len(early)%512), z), cat(early, make([]byte, 512-len(early)%512))},
	} {
		e, m, err := Split(c.img)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !bytes.Equal(e, c.wantEarly) {
			t.Errorf("%s: %d bytes in front of the main archive, want %d", c.name, len(e), len(c.wantEarly))
		}
		if !bytes.Equal(m, main) {
			t.Errorf("%s: the main archive came back changed (%d bytes, want %d)", c.name, len(m), len(main))
		}
	}

	if _, _, err := Split(cat(early, []byte{0x1f, 0x8b, 8, 0, 0, 0})); !errors.Is(err, ErrForeign) {
		t.Errorf("a gzip archive behind the microcode: %v, want ErrForeign", err)
	}
	for name, img := range map[string][]byte{
		"empty":                   nil,
		"noise":                   []byte("this is not an initramfs"),
		"zstd cut short":          cat(early, z[:len(z)/2]),
		"archive cut short":       main[:len(main)/2],
		"noise behind an archive": cat(early, []byte("noise")),
	} {
		_, _, err := Split(img)
		if err == nil || errors.Is(err, ErrForeign) {
			t.Errorf("%s: %v, want an error that is not ErrForeign", name, err)
		}
	}
}
