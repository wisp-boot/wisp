// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDpkgUnfinished(t *testing.T) {
	status := strings.Join([]string{
		"Package: linux-image-7.0.0-44-generic\nStatus: install ok installed\nVersion: 7.0.0-44.44\n",
		"Package: linux-image-6.8.0-151-generic\nStatus: install ok half-configured\nDepends: " + strings.Repeat("x, ", 40000) + "y\n",
		"Package: linux-image-6.17.0-1033-oem\nStatus: deinstall ok config-files\n",
		"Package: linux-modules-6.8.0-151-generic\nStatus: install ok unpacked\n",
		"Package: linux-modules-extra-6.8.0-151-generic\nStatus: install reinstreq half-installed\n",
		"Package: wisp\nStatus: install ok triggers-pending\n",
		"Package: firefox\nStatus: install ok half-configured\n",
		"Package: linux-firmware\nStatus: install ok unpacked\n",
		"Package: linux-image-5.15.0-1-generic\nStatus: purge ok not-installed\n",
	}, "\n")
	got := dpkgUnfinished(strings.NewReader(status))
	want := []string{
		"linux-image-6.8.0-151-generic is half-configured",
		"linux-modules-6.8.0-151-generic is unpacked",
		"linux-modules-extra-6.8.0-151-generic is half-installed",
		"wisp is triggers-pending",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got := dpkgUnfinished(strings.NewReader("")); got != nil {
		t.Errorf("an empty status file gave %q", got)
	}
}

// TestLockHeld takes the lock the way dpkg does, in another process: a
// process does not see its own record locks.
func TestLockHeld(t *testing.T) {
	if p := os.Getenv("WISP_TEST_HOLD_LOCK"); p != "" {
		f, err := os.OpenFile(p, os.O_RDWR, 0)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		if err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_WRLCK}); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Println("held")
		io.Copy(io.Discard, os.Stdin) // until the parent closes the pipe
		os.Exit(0)
	}
	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if lockHeld(path) {
		t.Fatal("a lock nobody holds is reported as held")
	}
	if lockHeld(path + ".absent") {
		t.Fatal("a lock file that does not exist is reported as held")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockHeld$")
	cmd.Env = append(os.Environ(), "WISP_TEST_HOLD_LOCK="+path)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if strings.TrimSpace(line) != "held" {
		t.Fatalf("the other process did not take the lock: %q", line)
	}
	if !lockHeld(path) {
		t.Error("a lock another process holds is reported as free")
	}
	waitForDpkg([]string{path}, 0) // a limit that has passed: returns at once
	stdin.Close()
	cmd.Wait()
	if lockHeld(path) {
		t.Error("the lock is still reported as held after its holder ended")
	}
}
