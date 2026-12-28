// SPDX-License-Identifier: GPL-2.0-only

package main

// Step 5c: the device-mapper devices as the booted system expects them.
// wisp-init creates the dm-crypt device and the root volume through the
// device-mapper ioctl, without udev; devtmpfs gives them /dev/dm-N and
// nothing else. For every named device-mapper device, once the dm-crypt
// device and the volume exist, the init does what an initramfs with udev
// leaves behind:
//
//   - /dev/mapper/<name>, as udev's 55-dm.rules makes it: a symbolic link to
//     ../dm-N. The root is named that way (the builder records the mount
//     source).
//   - a udev database record /run/udev/data/b<major>:<minor> with
//     DM_UDEV_PRIMARY_SOURCE_FLAG=1. When the system's udev coldplugs the
//     device (an "add" event), 55-dm.rules imports that flag from the
//     database as the sign that the device was activated properly; without
//     it the rules disable the device for every later rule: no /dev/disk
//     links, SYSTEMD_READY=0 and no device unit, and no LVM autoactivation,
//     so the volume group's other volumes (Debian's swap) never come up.
//     /run moves into the new root at switch_root.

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

// udevRecord is the udev database record of a device-mapper device that
// wisp-init activated: what 55-dm.rules imports on a coldplug "add" event.
const udevRecord = "E:DM_UDEV_PRIMARY_SOURCE_FLAG=1\nE:DM_UDEV_RULES_VSN=2\n"

// writeUdevRecord writes <dataDir>/b<major>:<minor>, unless a record is there.
func writeUdevRecord(dataDir string, d dmDevice) error {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return err
	}
	p := filepath.Join(dataDir, fmt.Sprintf("b%d:%d", d.major, d.minor))
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if os.IsExist(err) {
			return nil
		}
		return err
	}
	_, err = f.WriteString(udevRecord)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// deviceNodes is step 5c.
func deviceNodes(con *Console) {
	for _, d := range dmDevices("/sys/class/block") {
		if err := mapperLink("/dev", d); err != nil {
			con.Say("wisp-init: /dev/mapper/%s: %v", d.name, err)
		}
		if err := writeUdevRecord("/run/udev/data", d); err != nil {
			con.Say("wisp-init: udev record of %s: %v", d.name, err)
		}
	}
}
