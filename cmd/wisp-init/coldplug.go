// SPDX-License-Identifier: GPL-2.0-only

package main

// Step 2: coldplug without udev, kmod or depmod. A tiny device manager:
//
//  1. module table              lib/modules/<version>/modules.wisp, written by the builder from
//                               the modules' .modinfo (modtab): key, path, depends=, softdep=,
//                               alias= patterns, the kernel's builtin list and the boot list.
//                               The init never opens a module file itself; finit_module hands
//                               the compressed file to the kernel.
//  2. boot list                 what no device asks for and the way to the root needs, as the
//                               builder resolved it: dm_mod and dm_crypt, the modules of the
//                               cipher's algorithms, the root file system's driver. Each with
//                               its depends= and softdeps, dependency-first, in the table's order.
//                               The kernel would request these from a modprobe the initramfs
//                               does not have.
//  3. coldplug rounds           read every modalias under /sys/devices, match it against all
//                               alias patterns with fnmatch semantics, load the hits (+ depends=).
//                               Then scan /sys again: loading a bus driver (xhci) makes its
//                               children (USB keyboard, USB stick) appear. Repeat with a short
//                               settle pause until a round loads nothing new.
//  4. fallbacks                 if the LUKS container has not appeared, load every module of the
//                               storage subtrees; if no input device exists, load the HID and input
//                               subtrees. Then one more matching round for the children.
//
// The matcher is modtab.Match, a faithful port of the kernel's own glob_match
// (lib/glob.c), because the kernel uses exactly those semantics when it
// matches a modalias against a driver's alias patterns.

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"wisp/internal/luks"
	"wisp/internal/modtab"

	"golang.org/x/sys/unix"
)

var storageSubtrees = []string{
	"kernel/drivers/nvme",
	"kernel/drivers/ata",
	"kernel/drivers/scsi",
	"kernel/drivers/block",
	"kernel/drivers/mmc",
	"kernel/drivers/md",
	"kernel/drivers/usb",
	"kernel/drivers/virtio",
}

var inputSubtrees = []string{
	"kernel/drivers/hid",
	"kernel/drivers/input",
	"kernel/drivers/i2c",
	"kernel/drivers/usb",
}

type aliasEntry struct {
	pattern string
	key     string
}

// modTree is the module table of this initrd, indexed by key.
type modTree struct {
	Dir       string                    // /lib/modules/<version>
	Index     map[string]string         // key -> path relative to Dir
	Builtin   map[string]bool           // keys compiled into the kernel (no file)
	Boot      []string                  // the boot list: keys, in load order
	info      map[string]*modtab.Module // key -> record
	params    map[string]string         // module key -> parameters from the kernel command line
	blacklist map[string]bool           // keys never loaded on an alias match (/etc/wisp/modules.blacklist)
}

// newModTree reads the module table. A missing or malformed table halts: this
// archive was not built by a wisp that writes one, and loading modules by
// guesswork is not what a measured initrd does. A table without modules (a
// kernel with everything built in) is fine.
func newModTree(con *Console) *modTree {
	var uts unix.Utsname
	unix.Uname(&uts)
	dir := filepath.Join("/lib/modules", unix.ByteSliceToString(uts.Release[:]))
	cl, _ := os.ReadFile("/proc/cmdline")
	t := &modTree{Dir: dir, Index: map[string]string{}, Builtin: map[string]bool{},
		info: map[string]*modtab.Module{}, params: moduleParams(string(cl)), blacklist: map[string]bool{}}
	b, err := os.ReadFile(filepath.Join(dir, modtab.Name))
	if err != nil {
		halt(con, "%s: %v (the builder places this table; is the initrd built for kernel %s?)", modtab.Name, err, filepath.Base(dir))
	}
	tab, err := modtab.Parse(b)
	if err != nil {
		halt(con, "%v", err)
	}
	for i := range tab.Modules {
		m := &tab.Modules[i]
		t.Index[m.Key] = m.Path
		t.info[m.Key] = m
	}
	for _, k := range tab.Builtin {
		t.Builtin[k] = true
	}
	t.Boot = tab.Load
	if b, err := os.ReadFile(blacklistPath); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				t.blacklist[modtab.Key(line)] = true
			}
		}
	}
	return t
}

// blacklistPath lists modules the builder found blacklisted in /etc/modprobe.d.
// As with modprobe, a blacklisted module is skipped on an alias match but
// still loads as a dependency of something else.
const blacklistPath = "/etc/wisp/modules.blacklist"

// Path returns the absolute path of a module key, or "" if it is not a file.
func (t *modTree) Path(key string) string {
	rel, ok := t.Index[key]
	if !ok {
		return ""
	}
	return filepath.Join(t.Dir, filepath.FromSlash(rel))
}

func (t *modTree) infoFor(key string) *modtab.Module {
	if m, ok := t.info[key]; ok {
		return m
	}
	return &modtab.Module{Key: key}
}

// aliasTable lists the alias= patterns of every module in the table.
// Sorted by key so that, with several hits, the same module always loads first.
func (t *modTree) aliasTable() []aliasEntry {
	keys := make([]string, 0, len(t.Index))
	for k := range t.Index {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []aliasEntry
	for _, k := range keys {
		for _, pat := range t.infoFor(k).Aliases {
			out = append(out, aliasEntry{pattern: pat, key: k})
		}
	}
	return out
}

// load loads a module dependency-first. Returns how many modules this call
// attempted (failed attempts count too, so no round retries them forever).
func (t *modTree) load(con *Console, key string, loaded map[string]bool) int {
	return t.loadRec(con, key, loaded, map[string]bool{})
}

func (t *modTree) loadRec(con *Console, key string, loaded, inProgress map[string]bool) int {
	if loaded[key] || t.Builtin[key] || inProgress[key] {
		return 0
	}
	path := t.Path(key)
	if path == "" {
		return 0 // neither a file nor builtin: not in this initrd
	}
	inProgress[key] = true
	n := 0
	info := t.infoFor(key)
	deps := append([]string(nil), info.Depends...)
	sort.Strings(deps)
	for _, d := range deps {
		n += t.loadRec(con, d, loaded, inProgress)
	}
	for _, d := range info.SoftPre { // best effort, before the module
		n += t.loadRec(con, d, loaded, inProgress)
	}
	delete(inProgress, key)
	if loaded[key] {
		return n
	}
	if err := insmod(path, t.params[key]); err != nil && err != unix.EEXIST {
		con.Say("wisp-init: module %s: %v", t.Index[key], err)
	}
	loaded[key] = true
	for _, d := range info.SoftPost { // best effort, after the module
		n += t.loadRec(con, d, loaded, inProgress)
	}
	return n + 1
}

// loadSubtrees loads every module whose relpath lies under one of the prefixes.
func (t *modTree) loadSubtrees(con *Console, loaded map[string]bool, prefixes []string) int {
	keys := make([]string, 0, len(t.Index))
	for k := range t.Index {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	n := 0
	for _, k := range keys {
		rel := t.Index[k]
		for _, pre := range prefixes {
			if strings.HasPrefix(rel, pre) {
				n += t.load(con, k, loaded)
				break
			}
		}
	}
	return n
}

// scanModaliases collects every distinct modalias string under /sys/devices.
func scanModaliases() []string {
	seen := map[string]bool{}
	var out []string
	filepath.WalkDir("/sys/devices", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "modalias" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		if s := strings.TrimSpace(string(b)); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
		return nil
	})
	return out
}

// matchRound rescans /sys and loads every module whose alias matches a modalias.
func (t *modTree) matchRound(con *Console, aliases []aliasEntry, loaded map[string]bool) int {
	n := 0
	for _, ma := range scanModaliases() {
		for _, ae := range aliases {
			if !loaded[ae.key] && !t.blacklist[ae.key] && modtab.Match(ae.pattern, ma) {
				n += t.load(con, ae.key, loaded)
			}
		}
	}
	return n
}

func haveInputDevice() bool {
	names, _ := filepath.Glob("/sys/class/input/input*")
	return len(names) > 0
}

func coldplug(con *Console, c config) {
	t := newModTree(con)
	if len(t.Index) == 0 {
		con.Say("wisp-init: no modules in this initrd, coldplug skipped")
		return
	}
	loaded := map[string]bool{}
	for _, k := range t.Boot {
		t.load(con, k, loaded)
	}
	if len(t.Boot) > 0 {
		con.Say("wisp-init: boot list: %s", strings.Join(t.Boot, " "))
	}
	aliases := t.aliasTable()
	for round := 0; round < 16; round++ {
		if t.matchRound(con, aliases, loaded) == 0 {
			break
		}
		time.Sleep(300 * time.Millisecond) // settle: a bus driver must enumerate its children
	}
	con.Say("wisp-init: coldplug loaded %d modules", len(loaded))

	fallback := false
	if c.key != keyNone && c.luksUUID != "" {
		found := false
		for i := 0; i < 10; i++ { // ~2 s for late enumeration
			if _, err := luks.FindByUUID(c.luksUUID); err == nil {
				found = true
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if !found {
			con.Say("wisp-init: LUKS device %s not present after coldplug, loading all storage modules", c.luksUUID)
			t.loadSubtrees(con, loaded, storageSubtrees)
			fallback = true
		}
	}
	if c.key != keyNone && !haveInputDevice() {
		con.Say("wisp-init: no input device after coldplug, loading all input modules")
		t.loadSubtrees(con, loaded, inputSubtrees)
		fallback = true
	}
	if fallback {
		time.Sleep(500 * time.Millisecond)
		t.matchRound(con, aliases, loaded)
	}
}
