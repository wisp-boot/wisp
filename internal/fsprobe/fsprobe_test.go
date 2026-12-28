// SPDX-License-Identifier: GPL-2.0-only

package fsprobe

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

var testUUID = []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe}

const testUUIDString = "01234567-89ab-cdef-1032-547698badcfe"

// Image writes a file holding nothing but the superblock fields Probe reads.
func Image(t *testing.T, fstype string) string {
	t.Helper()
	b := make([]byte, 65536+4096)
	switch fstype {
	case "ext4":
		binary.LittleEndian.PutUint16(b[1024+0x38:], 0xEF53)
		copy(b[1024+0x68:], testUUID)
	case "xfs":
		copy(b, "XFSB")
		copy(b[0x20:], testUUID)
	case "btrfs":
		copy(b[65536+0x40:], "_BHRfS_M")
		copy(b[65536+0x20:], testUUID)
	}
	p := filepath.Join(t.TempDir(), fstype+".img")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProbe(t *testing.T) {
	for _, want := range []string{"ext4", "xfs", "btrfs"} {
		got, uuid, err := Probe(Image(t, want))
		if err != nil || got != want || uuid != testUUIDString {
			t.Errorf("%s: got %q %q %v", want, got, uuid, err)
		}
	}
	if _, _, err := Probe(Image(t, "none")); err == nil {
		t.Error("no superblock: expected an error")
	}
	if _, _, err := Probe(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("absent file: expected an error")
	}
}
