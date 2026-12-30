// SPDX-License-Identifier: GPL-2.0-only

package initrd

import (
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"wisp/internal/kmod"
	"wisp/internal/modtab"
)

// Resolution is the outcome of Resolve.
type Resolution struct {
	Order    []string        // module paths relative to the tree, dependency-first, deduplicated
	Builtin  []string        // requested names compiled into the kernel (no file)
	Missing  []string        // names, and dependencies of names, that are neither a module nor builtin
	Skipped  []Skipped       // directory-selected modules left out because the tree cannot load them
	Pulled   []string        // keys of emitted modules that only a dependency brought in from an excluded subtree, sorted (see Resolve)
	Firmware []string        // firmware file names the emitted modules declare (firmware= in .modinfo), sorted
	Table    []modtab.Module // the emitted modules' key, path, depends=, softdep= (resolved, see Resolve) and alias=, sorted by key
	Load     []string        // the boot list (BootList): keys of emitted modules, in load order; set by Build
	Unserved []string        // boot list names that neither an emitted module nor the kernel provides; set by Build
}

// Skipped is a directory-selected module that Resolve left out.
type Skipped struct {
	Path  string   // relative to the tree
	Lacks []string // what its dependency closure names that is neither a module nor builtin, sorted
}

// Resolve computes the exact set of module files to place in the initrd, in a
// deterministic load order, from [modules] entries (names and +dir:/-dir:
// selectors) against a /lib/modules/<version> tree.
//
// The dependency graph is read from each module's own .modinfo depends= field,
// never from modules.dep: that file is produced by depmod on the machine and
// its ordering depends on the depmod version, so two machines could emit
// different but equally valid orders and therefore different initrd bytes.
//
// The order is a post-order depth-first walk: first the bare names in manifest
// order, then the directory-selected modules in canonical relpath order, each
// module's dependency edges visited in sorted order. A pure function of
// (entries, module graph), so a verifier on another machine reproduces it
// from the same module files.
//
// A softdep= names a module or, often, an alias (ext4 asks for
// crypto-crc32c, which crc32c_generic and crc32c_intel provide). The table
// records it resolved: a name that is not the key of an emitted module and
// that an emitted module serves under an alias becomes that module's key
// (see BootList for the choice among several), unless the kernel has it built
// in; any other name stays as given. So the init, which looks softdeps up by
// key, loads what modprobe would have loaded. Softdeps pull nothing into the
// archive: they are resolved against the emitted modules only.
//
// Directory selectors declare a broad set with cutouts: +dir:<subtree>
// includes every module under it, -dir:<subtree> removes a subtree again and
// wins over +dir regardless of line order. Subtrees match whole path
// components (kernel/drivers matches kernel/drivers/net/x.ko but not
// kernel/drivers-foo). Cutouts shape only the top-level set: a dependency that
// lives in an excluded subtree is still pulled in when a selected module
// needs it. Such a module, unless a name asks for it, is listed in Pulled,
// and Build writes it into the module table without its alias patterns: it
// loads with the module that needs it and never for a device of its own.
// Otherwise a cutout would hold only until some selected module depends on a
// driver inside it. Ubuntu's 7.0 kernel ships xe-vfio-pci, which depends on
// the xe GPU driver; with kernel/drivers/gpu cut out, xe came in as its
// dependency all the same, and the coldplug loaded it for the GPU before the
// passphrase prompt.
//
// A name is a demand: when it, or anything in its dependency closure, is
// neither a module of the tree nor builtin, that is reported in Missing and
// Build refuses. A directory selector is a set: whatever the subtree holds
// that the tree can load. A selected module whose dependency closure reaches
// something that is neither a module nor builtin could not be loaded from the
// initrd either, so it is left out and reported in Skipped, and nothing is
// pulled in on its behalf. Kernel packages do ship such modules: Ubuntu's
// linux-modules carries v4l2loopback while its videodev is in
// linux-modules-extra, which a kernel installed as a mere dependency comes
// without.
func Resolve(entries []string, tree *kmod.Tree) (*Resolution, error) {
	var names, inc, exc []string
	for _, e := range entries {
		switch {
		case strings.HasPrefix(e, "+dir:"):
			inc = append(inc, strings.Trim(strings.TrimSpace(e[5:]), "/"))
		case strings.HasPrefix(e, "-dir:"):
			exc = append(exc, strings.Trim(strings.TrimSpace(e[5:]), "/"))
		default:
			names = append(names, e)
		}
	}

	var dirKeys []string
	if len(inc) > 0 {
		keys := make([]string, 0, len(tree.Index))
		for k := range tree.Index {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return tree.Index[keys[i]] < tree.Index[keys[j]] })
		for _, k := range keys {
			rp := tree.Index[k]
			if underAny(rp, inc) && !underAny(rp, exc) {
				dirKeys = append(dirKeys, k)
			}
		}
	}

	info := map[string]*modtab.Module{}
	fw := map[string][]string{}
	// read reads a module's .modinfo: depends= drives the resolution,
	// softdep=, alias= and firmware= are kept for the table and the firmware
	// set, which hold the emitted modules only.
	read := func(key string) (*modtab.Module, []string, error) {
		elf, err := kmod.Decompress(tree.Path(key))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", tree.Index[key], err)
		}
		m := &modtab.Module{Key: key, Path: tree.Index[key], Aliases: kmod.Aliases(elf)}
		for _, d := range kmod.Depends(elf) {
			m.Depends = append(m.Depends, kmod.Key(d))
		}
		sort.Strings(m.Depends)
		m.SoftPre, m.SoftPost = kmod.Softdep(elf) // raw names, resolved once the emitted set is known
		return m, kmod.Values(elf, "firmware"), nil
	}
	// deps reads a module's .modinfo once.
	deps := func(key string) ([]string, error) {
		if m, ok := info[key]; ok {
			return m.Depends, nil
		}
		m, f, err := read(key)
		if err != nil {
			return nil, err
		}
		info[key], fw[key] = m, f
		return m.Depends, nil
	}
	// Reading a .modinfo means decompressing the whole module, which for xz
	// in pure Go is slow: 14 s per build for Debian 13's tree on one core.
	// The modules the walk below starts from, the named and the
	// directory-selected ones, are therefore read ahead in parallel. The walk
	// takes them from info in its own order and finds what it would have
	// read, so the result is the same. A module that cannot be read is left
	// to the walk, which reports it as before.
	var ahead []string
	for _, n := range names {
		if _, ok := tree.Index[kmod.Key(n)]; ok {
			ahead = append(ahead, kmod.Key(n))
		}
	}
	readAhead(append(ahead, dirKeys...), read, info, fw)

	// lacks returns what stands between a module and being loadable: the keys
	// in its dependency closure that are neither a module of the tree nor
	// builtin, sorted. Empty for a module the tree can load.
	lacks := func(root string) ([]string, error) {
		var out []string
		walked := map[string]bool{}
		var walk func(key string) error
		walk = func(key string) error {
			if walked[key] {
				return nil
			}
			walked[key] = true
			if _, ok := tree.Index[key]; !ok {
				if !tree.Builtin[key] {
					out = append(out, key)
				}
				return nil
			}
			d, err := deps(key)
			if err != nil {
				return err
			}
			for _, x := range d {
				if err := walk(x); err != nil {
					return err
				}
			}
			return nil
		}
		if err := walk(root); err != nil {
			return nil, err
		}
		sort.Strings(out)
		return out, nil
	}

	res := &Resolution{}
	seen := map[string]bool{}
	var emitted []string
	var visit func(key string) error
	visit = func(key string) error {
		if seen[key] {
			return nil
		}
		seen[key] = true
		if _, ok := tree.Index[key]; !ok {
			if tree.Builtin[key] {
				res.Builtin = append(res.Builtin, key)
			} else {
				res.Missing = append(res.Missing, key)
			}
			return nil
		}
		d, err := deps(key)
		if err != nil {
			return err
		}
		for _, x := range d {
			if err := visit(x); err != nil {
				return err
			}
		}
		res.Order = append(res.Order, tree.Index[key])
		emitted = append(emitted, key)
		return nil
	}
	for _, n := range names {
		if err := visit(kmod.Key(n)); err != nil {
			return nil, err
		}
	}
	for _, k := range dirKeys {
		if seen[k] {
			continue // a name or a dependency brought it in already
		}
		l, err := lacks(k)
		if err != nil {
			return nil, err
		}
		if len(l) > 0 {
			res.Skipped = append(res.Skipped, Skipped{Path: tree.Index[k], Lacks: l})
			continue
		}
		if err := visit(k); err != nil {
			return nil, err
		}
	}
	named := map[string]bool{}
	for _, n := range names {
		named[kmod.Key(n)] = true
	}
	firmware := map[string]bool{}
	for _, k := range emitted {
		if !named[k] && underAny(tree.Index[k], exc) {
			res.Pulled = append(res.Pulled, k)
		}
		res.Table = append(res.Table, *info[k])
		for _, f := range fw[k] {
			firmware[f] = true
		}
	}
	look := newLookup(res.Table, tree)
	for i := range res.Table {
		m := &res.Table[i]
		m.SoftPre = look.softdeps(m.Key, m.SoftPre)
		m.SoftPost = look.softdeps(m.Key, m.SoftPost)
	}
	for f := range firmware {
		res.Firmware = append(res.Firmware, f)
	}
	sort.Strings(res.Firmware)
	sort.Strings(res.Pulled)
	sort.Slice(res.Table, func(i, j int) bool { return res.Table[i].Key < res.Table[j].Key })
	return res, nil
}

// readAhead reads the .modinfo of keys with as many workers as Go runs
// threads and stores what it read in info and fw. Keys that fail are left
// out; so are keys already in info.
func readAhead(keys []string, read func(string) (*modtab.Module, []string, error), info map[string]*modtab.Module, fw map[string][]string) {
	var todo []string
	seen := map[string]bool{}
	for _, k := range keys {
		if _, ok := info[k]; !ok && !seen[k] {
			seen[k] = true
			todo = append(todo, k)
		}
	}
	type result struct {
		m  *modtab.Module
		fw []string
	}
	out := make([]result, len(todo))
	next := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < runtime.GOMAXPROCS(0); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				if m, f, err := read(todo[i]); err == nil {
					out[i] = result{m, f}
				}
			}
		}()
	}
	for i := range todo {
		next <- i
	}
	close(next)
	wg.Wait()
	for i, k := range todo {
		if out[i].m != nil {
			info[k], fw[k] = out[i].m, out[i].fw
		}
	}
}

// AlwaysLoad heads every boot list: wisp-init opens LUKS through
// device-mapper, and no device asks for either module. (The init of 0.5.0 and
// earlier loaded these two by name.)
var AlwaysLoad = []string{"dm_mod", "dm_crypt"}

// BootList resolves the boot list: the names of a manifest's [load] section,
// after AlwaysLoad, to keys of emitted modules, in order and each once.
// wisp-init loads them, with their dependencies and softdeps, before it
// matches any device. A name is looked up as modprobe would look it up: the
// emitted module of that key; else nothing, when the kernel has it built in
// (by key, or by an alias of modules.builtin.modinfo); else an emitted module
// that has it among its alias= patterns. Of several such modules one is
// taken: a generic implementation before an architecture-specific one (a
// path under kernel/arch/), then the lowest key, so the choice is a function
// of the tree. The architecture-specific modules that need a CPU feature come
// in by the coldplug where the CPU has it; the generic one works everywhere.
// unserved lists the names nothing in the archive or the kernel provides, in
// order; some always are (no module calls itself crypto-xts(aes); the kernel
// builds that from the template), so whether the boot can work is not judged
// here but by the builder's rules (cmd/wisp/preflight.go).
func BootList(names []string, res *Resolution, tree *kmod.Tree) (load, unserved []string) {
	look := newLookup(res.Table, tree)
	seen := map[string]bool{}
	for _, n := range names {
		key, builtin := look.serve(n)
		switch {
		case key != "":
			if !seen[key] {
				seen[key] = true
				load = append(load, key)
			}
		case !builtin:
			unserved = append(unserved, n)
		}
	}
	return load, unserved
}

// lookup finds what serves a module name or an alias among the emitted
// modules and what the kernel has built in. Names and patterns are compared
// as modprobe compares them: '-' and '_' are the same outside a [...] class.
type lookup struct {
	emitted        map[string]bool
	builtin        map[string]bool
	builtinAliases []string   // normalized patterns
	byPref         []provider // emitted modules, generic first, then by key
}

type provider struct {
	key      string
	patterns []string // normalized alias= patterns
}

func newLookup(table []modtab.Module, tree *kmod.Tree) *lookup {
	l := &lookup{emitted: map[string]bool{}, builtin: tree.Builtin}
	for _, p := range tree.BuiltinAliases {
		l.builtinAliases = append(l.builtinAliases, modtab.Normalize(p))
	}
	for _, m := range table {
		l.emitted[m.Key] = true
		p := provider{key: m.Key}
		for _, a := range m.Aliases {
			p.patterns = append(p.patterns, modtab.Normalize(a))
		}
		l.byPref = append(l.byPref, p)
	}
	arch := map[string]bool{}
	for _, m := range table {
		arch[m.Key] = strings.HasPrefix(m.Path, "kernel/arch/")
	}
	sort.SliceStable(l.byPref, func(i, j int) bool {
		a, b := l.byPref[i].key, l.byPref[j].key
		if arch[a] != arch[b] {
			return !arch[a]
		}
		return a < b
	})
	return l
}

// serve returns the key of the emitted module that serves name, or "" with
// builtin set when the kernel has it built in, or "" when nothing serves it.
func (l *lookup) serve(name string) (key string, builtin bool) {
	k := kmod.Key(name)
	if l.emitted[k] {
		return k, false
	}
	if l.builtin[k] {
		return "", true
	}
	n := modtab.Normalize(name)
	for _, p := range l.builtinAliases {
		if modtab.Match(p, n) {
			return "", true
		}
	}
	for _, p := range l.byPref {
		for _, pat := range p.patterns {
			if modtab.Match(pat, n) {
				return p.key, false
			}
		}
	}
	return "", false
}

// softdeps resolves the softdep names of module self (see Resolve).
func (l *lookup) softdeps(self string, names []string) []string {
	var out []string
	for _, n := range names {
		k := kmod.Key(n)
		if !l.emitted[k] && !l.builtin[k] {
			if p, _ := l.serve(n); p != "" && p != self {
				k = p
			}
		}
		out = append(out, k)
	}
	return out
}

func underAny(relpath string, prefixes []string) bool {
	rp := filepath.ToSlash(relpath)
	for _, p := range prefixes {
		if rp == p || strings.HasPrefix(rp, p+"/") {
			return true
		}
	}
	return false
}
