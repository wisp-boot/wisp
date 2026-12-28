// SPDX-License-Identifier: GPL-2.0-only

package main

// Step 5c: the names of the device-mapper devices. wisp-init creates the
// dm-crypt device and the root volume through the device-mapper ioctl,
// without udev; devtmpfs gives them /dev/dm-N and nothing else. The root is
// named /dev/mapper/<name> (the builder records the mount source), so the
// init makes /dev/mapper/<name> itself, as udev's 55-dm.rules would: a
// symbolic link to ../dm-N, for every named device-mapper device, once the
// dm-crypt device and the volume exist.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// dmDevice is a device-mapper device as sysfs shows it.
type dmDevice struct {
	node         string // dm-N
	name         string // the device-mapper name
	major, minor uint32
}

// dmDevices lists the named device-mapper devices under classBlock
// (/sys/class/block), sorted by node.
func dmDevices(classBlock string) []dmDevice {
	dirs, _ := filepath.Glob(filepath.Join(classBlock, "dm-*"))
	sort.Strings(dirs)
	var out []dmDevice
	for _, d := range dirs {
		name, err := os.ReadFile(filepath.Join(d, "dm", "name"))
		if err != nil {
			continue
		}
		dev, err := os.ReadFile(filepath.Join(d, "dev"))
		if err != nil {
			continue
		}
		var major, minor uint32
		if _, err := fmt.Sscanf(strings.TrimSpace(string(dev)), "%d:%d", &major, &minor); err != nil {
			continue
		}
		n := strings.TrimSpace(string(name))
		if n == "" || n == "." || n == ".." || strings.Contains(n, "/") {
			continue
		}
		out = append(out, dmDevice{node: filepath.Base(d), name: n, major: major, minor: minor})
	}
	return out
}

// mapperLink makes <devDir>/mapper/<name> a symbolic link to ../<node>, as
// udev makes it. Where <devDir>/<node> is missing (a /dev on tmpfs, when
// devtmpfs could not be mounted) the block device node is created first.
// An existing entry is left as it is.
func mapperLink(devDir string, d dmDevice) error {
	link := filepath.Join(devDir, "mapper", d.name)
	if _, err := os.Lstat(link); err == nil {
		return nil
	}
	node := filepath.Join(devDir, d.node)
	if _, err := os.Stat(node); err != nil {
		if err := unix.Mknod(node, unix.S_IFBLK|0o600, int(unix.Mkdev(d.major, d.minor))); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(devDir, "mapper"), 0o755); err != nil {
		return err
	}
	return os.Symlink("../"+d.node, link)
}

// deviceNodes is step 5c.
func deviceNodes(con *Console) {
	for _, d := range dmDevices("/sys/class/block") {
		if err := mapperLink("/dev", d); err != nil {
			con.Say("wisp-init: /dev/mapper/%s: %v", d.name, err)
		}
	}
}
