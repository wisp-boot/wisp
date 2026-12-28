// SPDX-License-Identifier: GPL-2.0-only

package main

// What the builder learns from the running system, deliberately little:
// the LUKS container from /etc/crypttab, and the root LV's device-mapper
// table if the root file system lives on a logical volume over the container.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"wisp/internal/fsprobe"
	"wisp/internal/luks"
)

// crypttabEntry is one line of /etc/crypttab.
type crypttabEntry struct {
	target, source, options string
}

func readCrypttab(path string) ([]crypttabEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []crypttabEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) < 2 {
			continue
		}
		e := crypttabEntry{target: fs[0], source: fs[1]}
		if len(fs) >= 4 {
			e.options = fs[3]
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// rootContainer returns the UUID of the LUKS2 container the running root
// file system is on: the container its dm-crypt device was opened from.
// cryptsetup names it in the device-mapper UUID (CRYPT-LUKS2-<uuid without
// dashes>-<name>); a crypttab entry with the device's name must name the same
// container. Other entries of crypttab are other containers (a data disk, a
// swap with a random key) and play no part. Without a dm-crypt device under
// the root there is nothing to take; wisp.conf has to say which container.
func rootContainer(key string, entries []crypttabEntry, crypt *dmInfo, uuidOf func(string) (string, error)) (string, error) {
	if crypt == nil {
		return "", fmt.Errorf("key=%s, but the root file system is not on dm-crypt; set luks.uuid in wisp.conf", key)
	}
	fromDM, haveDM := luksUUIDFromDM(crypt.uuid)
	for _, e := range entries {
		if e.target != crypt.name {
			continue
		}
		u, err := uuidOf(e.source)
		if err != nil {
			return "", fmt.Errorf("crypttab %s: %w", e.source, err)
		}
		if haveDM && u != fromDM {
			return "", fmt.Errorf("/etc/crypttab names %s for %s, but %s was opened from the LUKS container %s", e.source, crypt.name, crypt.name, fromDM)
		}
		return u, nil
	}
	if haveDM {
		return fromDM, nil
	}
	return "", fmt.Errorf("the root's dm-crypt device %s is not a LUKS2 container opened by cryptsetup (device-mapper UUID %q) and /etc/crypttab has no entry %s; set luks.uuid in wisp.conf", crypt.name, crypt.uuid, crypt.name)
}

// luksUUIDFromDM reads the container UUID from the device-mapper UUID that
// cryptsetup gives a LUKS2 mapping: CRYPT-LUKS2-<32 hex digits>-<name>.
func luksUUIDFromDM(dmUUID string) (string, bool) {
	rest, ok := strings.CutPrefix(dmUUID, "CRYPT-LUKS2-")
	if !ok || len(rest) < 33 || rest[32] != '-' {
		return "", false
	}
	h := strings.ToLower(rest[:32])
	for _, c := range h {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return "", false
		}
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], true
}

// luksUUIDOf resolves a crypttab source to the container UUID.
func luksUUIDOf(source string) (string, error) {
	if u, ok := strings.CutPrefix(source, "UUID="); ok {
		return strings.ToLower(u), nil
	}
	if strings.HasPrefix(source, "/dev/disk/by-uuid/") {
		return strings.ToLower(filepath.Base(source)), nil
	}
	return luks.UUID(source)
}

// rootMount is the root file system's line of /proc/self/mountinfo.
type rootMount struct {
	source string // the mounted device
	fstype string
	fsroot string // the directory of the file system that is mounted; "/" unless a subtree or subvolume
}

// rootMountFrom finds the mount of "/" in mountinfo text. The last match
// wins: a later mount on "/" covers the earlier ones.
func rootMountFrom(r io.Reader) (rootMount, error) {
	var found *rootMount
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		// mount ID, parent ID, major:minor, root, mount point, options, optional..., "-", fstype, source, super options
		if len(fs) < 10 || fs[4] != "/" {
			continue
		}
		for i := 6; i < len(fs); i++ {
			if fs[i] == "-" && i+2 < len(fs) {
				found = &rootMount{source: fs[i+2], fstype: fs[i+1], fsroot: fs[3]}
				break
			}
		}
	}
	if err := sc.Err(); err != nil {
		return rootMount{}, err
	}
	if found == nil {
		return rootMount{}, fmt.Errorf("root mount not found in /proc/self/mountinfo")
	}
	return *found, nil
}

// checkRootMount rejects what wisp-init could not mount: it mounts the root
// file system without options, so a btrfs root that is a subvolume would come
// up as the top of the file system, without /sbin/init. (A subvolume made
// the default with `btrfs subvolume set-default` would work, but cannot be
// told apart here; it is rejected too.)
func checkRootMount(m rootMount) error {
	if m.fstype == "btrfs" && m.fsroot != "/" {
		return fmt.Errorf("the root file system is the btrfs subvolume %s of %s; wisp-init mounts the root without options and would get the top of the file system. Root mount options (subvol=) are not supported yet", m.fsroot, m.source)
	}
	return nil
}

// rootDevice returns the root mount after checking that wisp-init can mount it.
func rootDevice() (rootMount, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return rootMount{}, err
	}
	defer f.Close()
	m, err := rootMountFrom(f)
	if err != nil {
		return rootMount{}, err
	}
	if err := checkRootMount(m); err != nil {
		return rootMount{}, err
	}
	return m, nil
}

// dmInfo describes a device-mapper device from sysfs.
type dmInfo struct {
	node  string // dm-N
	name  string
	uuid  string
	devno string // major:minor
}

// dmOf resolves /dev/mapper/<name>, /dev/dm-N or a major:minor to its dm info.
func dmOf(dev string) (*dmInfo, error) {
	target := dev
	if resolved, err := filepath.EvalSymlinks(dev); err == nil {
		target = resolved
	}
	base := filepath.Base(target)
	dirs, _ := filepath.Glob("/sys/class/block/dm-*")
	for _, d := range dirs {
		node := filepath.Base(d)
		name, _ := os.ReadFile(filepath.Join(d, "dm", "name"))
		uuid, _ := os.ReadFile(filepath.Join(d, "dm", "uuid"))
		devno, _ := os.ReadFile(filepath.Join(d, "dev"))
		info := &dmInfo{node: node, name: strings.TrimSpace(string(name)), uuid: strings.TrimSpace(string(uuid)), devno: strings.TrimSpace(string(devno))}
		if node == base || info.name == strings.TrimPrefix(dev, "/dev/mapper/") || info.devno == dev {
			return info, nil
		}
	}
	return nil, fmt.Errorf("%s is not a device-mapper device", dev)
}

// rootLayout is what the builder needs to know about the root file system.
type rootLayout struct {
	device string  // the root mount's source
	fstype string  // the root mount's file system type
	crypt  *dmInfo // the dm-crypt device, if root is on or over one
	lvmTab string  // recorded lvm.tab content, if root is a linear LV over crypt
	lvName string
	onDM   bool
}

// inspectRoot classifies the root file system: plain device, directly on
// dm-crypt, or a logical volume over dm-crypt (then the LV table is
// recorded with the crypt device replaced by @crypt@). Any other topology
// is an error: the initramfs could not find the root.
func inspectRoot() (*rootLayout, error) {
	rm, err := rootDevice()
	if err != nil {
		return nil, err
	}
	dev := rm.source
	lay := &rootLayout{device: dev, fstype: rm.fstype}
	info, err := dmOf(dev)
	if err != nil {
		return lay, nil // a plain partition
	}
	lay.onDM = true
	kind, err := dmKind(info)
	if err != nil {
		return nil, err
	}
	if kind == "crypt" {
		lay.crypt = info
		return lay, nil
	}
	out, err := dmTable(info.name)
	if err != nil {
		return nil, err
	}
	var lines []string
	backing := ""
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fs := strings.Fields(line)
		if len(fs) < 5 || fs[2] != "linear" {
			return nil, fmt.Errorf("root LV %s has a %q segment; only linear volumes over one device are supported", info.name, line)
		}
		if backing == "" {
			backing = fs[3]
		} else if backing != fs[3] {
			return nil, fmt.Errorf("root LV %s spans more than one physical volume; not supported", info.name)
		}
		lines = append(lines, strings.ReplaceAll(line, fs[3], "@crypt@"))
	}
	crypt, err := dmOf(backing)
	if err != nil {
		return nil, fmt.Errorf("root LV %s does not sit directly on a dm-crypt device (backing %s); LVM without LUKS is not supported yet", info.name, backing)
	}
	if k, err := dmKind(crypt); err != nil || k != "crypt" {
		return nil, fmt.Errorf("root LV %s does not sit directly on a dm-crypt device (backing %s); LVM without LUKS is not supported yet", info.name, backing)
	}
	lay.crypt = crypt
	lay.lvName = info.name
	lay.lvmTab = "# recorded by wisp build: device-mapper table of the root LV; @crypt@ = the dm-crypt device at boot\nname " + info.name + "\n"
	if info.uuid != "" {
		lay.lvmTab += "uuid " + info.uuid + "\n"
	} else {
		fmt.Fprintf(os.Stderr, "wisp: the root volume %s has no device-mapper UUID (it was activated by a tool that did not set one); the volume table is recorded without, and lvm2 will not recognise the volume at run time\n", info.name)
	}
	lay.lvmTab += strings.Join(lines, "\n") + "\n"
	return lay, nil
}

// configuredRootFS returns the type wisp-init will find for the root that
// wisp.conf names, as far as the builder can tell: the type of the root
// mounted now when root names that device (the same device number, or for
// UUID= the same file system UUID); else the type in the superblock of the
// device root names; else "", when that device cannot be read now.
func configuredRootFS(root string, lay *rootLayout) string {
	cur := func() string { return probedAs(lay.fstype) }
	if u, ok := strings.CutPrefix(root, "UUID="); ok {
		u = strings.ToLower(u)
		if lay.device != "" {
			if _, uu, err := fsprobe.Probe(lay.device); err == nil && uu == u {
				return cur()
			}
		}
		root = "/dev/disk/by-uuid/" + u
	} else if lay.device != "" {
		var a, b unix.Stat_t
		if unix.Stat(root, &a) == nil && unix.Stat(lay.device, &b) == nil &&
			a.Mode&unix.S_IFMT == unix.S_IFBLK && b.Mode&unix.S_IFMT == unix.S_IFBLK && a.Rdev == b.Rdev {
			return cur()
		}
	}
	t, _, err := fsprobe.Probe(root)
	if err != nil {
		return ""
	}
	return t
}

// dmTable runs `dmsetup table`; a variable so that tests can replace it.
var dmTable = func(name string) (string, error) {
	out, err := exec.Command("dmsetup", "table", name).Output()
	if err != nil {
		return "", fmt.Errorf("dmsetup table %s: %w (root privileges and the dmsetup package are needed)", name, err)
	}
	return string(out), nil
}

// kindFrom classifies a device-mapper device as "crypt" or "lvm". The UUID
// prefix decides when there is one (cryptsetup and lvm2 always set it). A
// device without UUID, as a volume activated from a bare table has, is judged
// by the target of its table: crypt, or linear for a logical volume.
func kindFrom(name, uuid, table string) (string, error) {
	switch {
	case strings.HasPrefix(uuid, "CRYPT-"):
		return "crypt", nil
	case strings.HasPrefix(uuid, "LVM-"):
		return "lvm", nil
	case uuid != "":
		return "", fmt.Errorf("root is on device-mapper device %s (%s), which is neither dm-crypt nor LVM", name, uuid)
	}
	target := ""
	for _, line := range strings.Split(strings.TrimSpace(table), "\n") {
		fs := strings.Fields(line)
		if len(fs) < 3 {
			continue
		}
		if target != "" && target != fs[2] {
			return "", fmt.Errorf("root is on device-mapper device %s without UUID and with mixed targets (%s, %s); not supported", name, target, fs[2])
		}
		target = fs[2]
	}
	switch target {
	case "crypt":
		return "crypt", nil
	case "linear":
		return "lvm", nil
	}
	return "", fmt.Errorf("root is on device-mapper device %s without UUID and with target %q, which is neither dm-crypt nor a linear volume", name, target)
}

func dmKind(info *dmInfo) (string, error) {
	if info.uuid != "" {
		return kindFrom(info.name, info.uuid, "")
	}
	table, err := dmTable(info.name)
	if err != nil {
		return "", err
	}
	return kindFrom(info.name, "", table)
}
