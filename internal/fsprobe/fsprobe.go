// SPDX-License-Identifier: GPL-2.0-only

// Package fsprobe reads a file system's type and UUID from its superblock,
// for wisp-init, which has no udev and no /dev/disk/by-uuid, and for the
// builder, which has to know what the init will find:
//
//	ext2/3/4  superblock at 1024:  magic 0xEF53 at +0x38,     UUID at +0x68 (16 bytes)
//	xfs       superblock at 0:     magic "XFSB" at 0,         UUID at 0x20 (16 bytes)
//	btrfs     superblock at 65536: magic "_BHRfS_M" at +0x40, FSID at +0x20 (16 bytes)
//
// Every ext file system is reported as ext4, the driver that mounts all three.
package fsprobe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

// Probe returns the type (ext4, xfs or btrfs) and the UUID of the file
// system on dev.
func Probe(dev string) (fstype, uuid string, err error) {
	f, err := os.Open(dev)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	b := make([]byte, 65536+4096)
	n, _ := f.ReadAt(b, 0)
	b = b[:n]
	fmtUUID := func(u []byte) string {
		return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	}
	switch {
	case len(b) >= 1024+0x78 && binary.LittleEndian.Uint16(b[1024+0x38:]) == 0xEF53:
		return "ext4", fmtUUID(b[1024+0x68 : 1024+0x78]), nil
	case len(b) >= 0x30 && bytes.Equal(b[0:4], []byte("XFSB")):
		return "xfs", fmtUUID(b[0x20:0x30]), nil
	case len(b) >= 65536+0x48 && bytes.Equal(b[65536+0x40:65536+0x48], []byte("_BHRfS_M")):
		return "btrfs", fmtUUID(b[65536+0x20 : 65536+0x30]), nil
	}
	return "", "", fmt.Errorf("%s: no ext4/xfs/btrfs superblock", dev)
}
