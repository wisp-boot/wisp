// SPDX-License-Identifier: GPL-2.0-only

package main

// wisp check: is every installed kernel's initramfs what a build gives now?
//
// A build is a pure function of its declared inputs, so the question has an
// exact answer: build again, in memory, and compare with the image under
// /boot, entry by entry. What differs falls into one of two classes.
//
// A problem is a difference in what wisp-init acts on at the next boot and
// that no longer describes this machine: the LUKS table against the header
// (a keyslot was added or removed: the init compares the two and halts), the
// volume table against the root volume (it was resized or moved), the
// runtime configuration, a key provider's configuration. Also a problem: a
// kernel without an initramfs, an image that cannot be read, a build that
// fails now (the next kernel hook or trigger run fails the same way), and a
// kernel package, or wisp itself, that dpkg has not finished.
//
// Stale is every other difference: firmware, microcode, modules, the keymap,
// the init of another wisp version. The image is older than the system. That
// is the normal state of every kernel but the newest after a firmware update,
// because the trigger rebuilds the newest only, and such an image boots as it
// did before.
//
// An image another generator made is named and left alone: after the first
// installation the older kernels keep theirs on purpose.
//
// Exit status 0 without a problem, 1 with one. Nothing is written.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"wisp/internal/initrd"
	"wisp/internal/modtab"
)

const (
	lvlOK = iota
	lvlNote
	lvlStale
	lvlProblem
)

// report writes the findings, one line each: "<kernel or dpkg>: <class>: <text>".
type report struct {
	w        io.Writer
	journal  bool // w is the journal: each line carries its priority, so a problem shows as an error
	problems int
}

func (r *report) line(level int, subject, format string, a ...any) {
	word, prio := "ok", "<6>"
	switch level {
	case lvlNote:
		word, prio = "note", "<5>"
	case lvlStale:
		word, prio = "stale", "<5>"
	case lvlProblem:
		word, prio = "problem", "<3>"
		r.problems++
	}
	if !r.journal {
		prio = ""
	}
	fmt.Fprintf(r.w, "%s%s: %s: %s\n", prio, subject, word, fmt.Sprintf(format, a...))
}

// toJournal reports whether f is the stream systemd connected to the journal
// (JOURNAL_STREAM names its device and inode).
func toJournal(f *os.File) bool {
	want := os.Getenv("JOURNAL_STREAM")
	if want == "" {
		return false
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return false
	}
	return want == fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	kver := fs.String("k", "all", "kernel version (default: every installed kernel)")
	bootDir := fs.String("b", "/boot", "the directory that holds the kernels and their images")
	wait := fs.Bool("wait", false, "wait while a dpkg or apt run holds the package database")
	verbose := fs.Bool("v", false, "list every entry that differs")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() > 0 {
		return die("check: unexpected argument %s", fs.Arg(0))
	}
	if os.Geteuid() != 0 {
		return die("check: needs root: it reads the images under %s, the LUKS header and the volume table", *bootDir)
	}
	if *wait {
		waitForDpkg(dpkgLocks, 6*time.Hour)
	}
	rep := &report{w: os.Stdout, journal: toJournal(os.Stdout)}
	versions := []string{*kver}
	if *kver == "all" {
		versions = installedKernels(*bootDir)
		if len(versions) == 0 {
			rep.line(lvlNote, "wisp", "no kernel under %s", *bootDir)
		}
	}
	for _, v := range versions {
		checkKernel(rep, v, *bootDir, *verbose)
	}
	if f, err := os.Open(dpkgStatus); err == nil {
		for _, s := range dpkgUnfinished(f) {
			rep.line(lvlProblem, "dpkg", "%s; dpkg --configure -a finishes what it can", s)
		}
		f.Close()
	}
	if rep.problems > 0 {
		return 1
	}
	return 0
}

// checkKernel compares one kernel's image with a build made now.
func checkKernel(rep *report, kernel, bootDir string, verbose bool) {
	path := filepath.Join(bootDir, "initrd.img-"+kernel)
	rebuild := "update-initramfs -u -k " + kernel + " rebuilds it"
	img, rerr := os.ReadFile(path)
	switch {
	case os.IsNotExist(rerr):
		rep.line(lvlProblem, kernel, "no initramfs: %s does not exist; update-initramfs -c -k %s builds it", path, kernel)
	case rerr != nil:
		rep.line(lvlProblem, kernel, "%v", rerr)
	}
	_, res, facts, berr := construct(buildOpts{kernel: kernel, compress: "zstd"})
	if berr != nil {
		rep.line(lvlProblem, kernel, "a build fails now, as the next kernel hook or trigger run will: %v", berr)
	}
	for _, w := range omittedKeyslots(facts) {
		rep.line(lvlNote, kernel, "%s", w)
	}
	if rerr != nil {
		return
	}
	early, main, err := initrd.Split(img)
	if errors.Is(err, initrd.ErrForeign) {
		rep.line(lvlNote, kernel, "%s was made by another generator, not by wisp", path)
		return
	}
	if err != nil {
		rep.line(lvlProblem, kernel, "%s cannot be read as an initramfs: %v; %s", path, err, rebuild)
		return
	}
	if berr == nil && bytes.Equal(early, res.Early) && bytes.Equal(main, res.Cpio) {
		rep.line(lvlOK, kernel, "%s is what a build gives now", path)
		return
	}
	old, _, err := initrd.ReadCpio(main)
	if err != nil {
		rep.line(lvlProblem, kernel, "%s cannot be read as an initramfs: %v; %s", path, err, rebuild)
		return
	}
	if !isWisp(old, kernel) {
		rep.line(lvlNote, kernel, "%s was made by another generator, not by wisp", path)
		return
	}
	if berr != nil {
		return // nothing to compare with
	}
	cur, _, _ := initrd.ReadCpio(res.Cpio)
	d := compareImages(old, cur, !bytes.Equal(early, res.Early))
	for _, p := range d.problems {
		rep.line(lvlProblem, kernel, "%s; %s", p, rebuild)
	}
	if len(d.stale) > 0 {
		rep.line(lvlStale, kernel, "%s is older than the system: %s differ from what a build gives now; %s", path, strings.Join(d.stale, ", "), rebuild)
	}
	if verbose {
		for _, n := range d.names {
			fmt.Fprintf(rep.w, "    %s\n", n)
		}
	}
}

// isWisp reports whether an archive was built by wisp: it holds the module
// table, or the runtime configuration.
func isWisp(entries []initrd.Entry, kernel string) bool {
	for _, e := range entries {
		if e.Name == "lib/modules/"+kernel+"/"+modtab.Name || e.Name == "etc/wisp/wisp.conf" {
			return true
		}
	}
	return false
}

// imageDiff is what compareImages found.
type imageDiff struct {
	problems []string // what the next boot of this kernel would act on wrongly
	stale    []string // what else differs, by kind
	names    []string // every entry that differs, sorted
}

// compareImages sorts the differences between the archive under /boot (old)
// and the one a build gives now (cur) into problems and staleness.
func compareImages(old, cur []initrd.Entry, earlyDiffers bool) imageDiff {
	om, cm := map[string]initrd.Entry{}, map[string]initrd.Entry{}
	for _, e := range old {
		om[e.Name] = e
	}
	for _, e := range cur {
		cm[e.Name] = e
	}
	var d imageDiff
	changed := map[string]bool{} // in both, not the same
	for name, o := range om {
		c, ok := cm[name]
		if !ok {
			d.names = append(d.names, name)
		} else if o.Mode != c.Mode || !bytes.Equal(o.Data, c.Data) {
			d.names = append(d.names, name)
			changed[name] = true
		}
	}
	for name := range cm {
		if _, ok := om[name]; !ok {
			d.names = append(d.names, name)
		}
	}
	sort.Strings(d.names)

	var modules, firmware, keyConf int
	var other []string
	for _, n := range d.names {
		switch {
		case n == "init":
			d.stale = append(d.stale, "/init (another wisp version built the image)")
		case n == "etc/wisp/luks.tab" && changed[n]:
			d.problems = append(d.problems, "the LUKS header changed after the image was built (etc/wisp/luks.tab differs); wisp-init compares the two and halts")
		case n == "etc/wisp/lvm.tab" && changed[n]:
			d.problems = append(d.problems, "the root volume's table changed after the image was built (etc/wisp/lvm.tab differs); wisp-init would map the volume as it was")
		case n == "etc/wisp/wisp.conf":
			keys := confDiff(om[n].Data, cm[n].Data)
			switch {
			case len(keys) == 1 && keys[0] == "keymap":
				// the keymap file differs too and is named there
			case len(keys) > 0:
				d.problems = append(d.problems, fmt.Sprintf("the image was built for another setup (etc/wisp/wisp.conf differs in %s)", strings.Join(keys, ", ")))
			default:
				other = append(other, n)
			}
		case strings.HasPrefix(n, "etc/wisp/key/"):
			keyConf++
		case n == "etc/wisp/keymap.bin":
			d.stale = append(d.stale, "the keymap")
		case n == "etc/wisp/modules.blacklist":
			d.stale = append(d.stale, "the module blacklist")
		case strings.HasPrefix(n, "usr/lib/wisp/key/"):
			d.stale = append(d.stale, "the key provider")
		case strings.HasPrefix(n+"/", "lib/modules/"):
			modules++
		case strings.HasPrefix(n+"/", "lib/firmware/"):
			firmware++
		default:
			other = append(other, n)
		}
	}
	if keyConf > 0 {
		d.problems = append(d.problems, fmt.Sprintf("the key provider's configuration changed after the image was built (%d entries under etc/wisp/key differ)", keyConf))
	}
	if modules > 0 {
		d.stale = append(d.stale, fmt.Sprintf("%d module entries", modules))
	}
	if firmware > 0 {
		d.stale = append(d.stale, fmt.Sprintf("%d firmware entries", firmware))
	}
	if earlyDiffers {
		d.stale = append(d.stale, "the microcode")
	}
	if len(other) > 4 {
		other = append(other[:4], fmt.Sprintf("%d more entries", len(other)-4))
	}
	d.stale = append(d.stale, other...)
	if len(d.problems) == 0 && len(d.stale) == 0 {
		d.stale = append(d.stale, "the archive's metadata (its entries are the same)")
	}
	return d
}

// confDiff lists the keys whose values differ between two wisp.conf texts, sorted.
func confDiff(a, b []byte) []string {
	ma, _ := parseConf(string(a))
	mb, _ := parseConf(string(b))
	var keys []string
	for k, v := range ma {
		if w, ok := mb[k]; !ok || w != v {
			keys = append(keys, k)
		}
	}
	for k := range mb {
		if _, ok := ma[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}
