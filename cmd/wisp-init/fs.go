// SPDX-License-Identifier: GPL-2.0-only

package main

// File system type and UUID straight from the superblock (internal/fsprobe):
// there is no udev and no /dev/disk/by-uuid in the initramfs.

import (
	"os"
	"path/filepath"
	"strings"

	"wisp/internal/fsprobe"
)

func fsProbe(dev string) (fstype, uuid string, err error) { return fsprobe.Probe(dev) }

// blockByFSUUID finds the block device carrying this file system UUID: the
// given candidate first, then everything under /sys/class/block.
func blockByFSUUID(uuid string, first string) (string, error) {
	uuid = strings.ToLower(uuid)
	cands := []string{first}
	if names, err := filepath.Glob("/sys/class/block/*"); err == nil {
		for _, n := range names {
			cands = append(cands, "/dev/"+filepath.Base(n))
		}
	}
	for _, dev := range cands {
		if _, u, err := fsProbe(dev); err == nil && u == uuid {
			return dev, nil
		}
	}
	return "", os.ErrNotExist
}
