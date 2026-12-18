// SPDX-License-Identifier: GPL-2.0-only

package main

// What "wisp check" reads of dpkg: the state of the packages whose maintainer
// scripts run wisp, and whether a dpkg or apt run is under way. Both straight
// from dpkg's files, without calling a tool.

import (
	"bufio"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const dpkgStatus = "/var/lib/dpkg/status"

// dpkgLocks are the locks a package run holds: apt the first for its whole
// transaction, dpkg the second while it runs.
var dpkgLocks = []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"}

// dpkgUnfinished reads a dpkg status file and lists the kernel packages, and
// wisp itself, that are in none of dpkg's resting states: unpacked,
// half-configured, half-installed, waiting for a trigger. A kernel package
// stays half-configured when a hook of its postinst fails, and every apt run
// after that fails on it.
func dpkgUnfinished(r io.Reader) []string {
	var out []string
	pkg := ""
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<24) // a Depends or Provides line can be long
	for sc.Scan() {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "Package:"); ok {
			pkg = strings.TrimSpace(v)
			continue
		}
		v, ok := strings.CutPrefix(line, "Status:")
		if !ok || !(pkg == "wisp" || strings.HasPrefix(pkg, "linux-image-") || strings.HasPrefix(pkg, "linux-modules-")) {
			continue
		}
		f := strings.Fields(v) // want, flag, state
		if len(f) != 3 {
			continue
		}
		switch f[2] {
		case "installed", "config-files", "not-installed":
		default:
			out = append(out, pkg+" is "+f[2])
		}
	}
	sort.Strings(out)
	return out
}

// lockHeld reports whether another process holds a POSIX record lock on the
// file, which is how dpkg and apt lock. A file that cannot be opened is not held.
func lockHeld(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	lk := unix.Flock_t{Type: unix.F_WRLCK, Whence: 0}
	if err := unix.FcntlFlock(f.Fd(), unix.F_GETLK, &lk); err != nil {
		return false
	}
	return lk.Type != unix.F_UNLCK
}

// waitForDpkg returns when none of the locks has been held for a moment, or
// after limit. In the middle of a package run a new kernel is unpacked and has
// no initramfs yet; that is not what a check is to report.
func waitForDpkg(locks []string, limit time.Duration) {
	deadline := time.Now().Add(limit)
	for free := 0; free < 2 && time.Now().Before(deadline); {
		held := false
		for _, l := range locks {
			held = held || lockHeld(l)
		}
		if held {
			free = 0
			time.Sleep(2 * time.Second)
		} else {
			free++
			time.Sleep(500 * time.Millisecond)
		}
	}
}
