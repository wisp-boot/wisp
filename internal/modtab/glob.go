// SPDX-License-Identifier: GPL-2.0-only

package modtab

// The alias matcher, shared by the init and the builder. wisp-init matches a
// device's modalias against the alias= patterns of the modules (coldplug);
// the builder looks up a module name or alias among them the same way when it
// resolves softdeps and the boot list. The kernel uses exactly these
// semantics when it matches a modalias against a driver's alias patterns, so
// the matcher is a faithful port of the kernel's own glob_match (lib/glob.c,
// GPL-2.0-only).

// Match matches str against an fnmatch-style pattern: '*' (any run),
// '?' (one character), '[...]' with ranges and '!'/'^' negation, '\' escapes.
// A '[' without a closing ']' is a literal. Port of the Linux kernel's
// lib/glob.c glob_match; reads beyond the end yield 0, which stands in for the
// NUL terminator of the C strings.
func Match(pat, str string) bool {
	at := func(s string, i int) byte {
		if i >= 0 && i < len(s) {
			return s[i]
		}
		return 0
	}
	si, pi := 0, 0
	backPat, backStr := -1, -1
	for {
		c := at(str, si)
		si++
		d := at(pat, pi)
		pi++

		literal := false
		backtrack := false

		switch d {
		case '?':
			if c == 0 {
				return false
			}
		case '*':
			if at(pat, pi) == 0 {
				return true
			}
			backPat = pi
			si--
			backStr = si
		case '[':
			if c == 0 {
				return false
			}
			inverted := at(pat, pi) == '!' || at(pat, pi) == '^'
			cls := pi
			if inverted {
				cls++
			}
			a := at(pat, cls)
			cls++
			match := false
			malformed := false
			for {
				if a == 0 {
					malformed = true
					break
				}
				b := a
				if at(pat, cls) == '-' && at(pat, cls+1) != ']' {
					b = at(pat, cls+1)
					if b == 0 {
						malformed = true
						break
					}
					cls += 2
				}
				if a <= c && c <= b {
					match = true
				}
				a = at(pat, cls)
				cls++
				if a == ']' {
					break
				}
			}
			switch {
			case malformed:
				literal = true
			case match == inverted:
				backtrack = true
			default:
				pi = cls
			}
		case '\\':
			d = at(pat, pi)
			pi++
			literal = true
		default:
			literal = true
		}

		if literal {
			if c == d {
				if d == 0 {
					return true
				}
			} else {
				backtrack = true
			}
		}
		if backtrack {
			if c == 0 || backPat < 0 {
				return false
			}
			pi = backPat
			backStr++
			si = backStr
		}
	}
}

// Normalize replaces '-' by '_' outside [...] classes, as kmod's
// alias_normalize does: modprobe compares a module name or alias with the
// alias= patterns in that form, so crypto-crc32c and crypto_crc32c are the
// same name. The builder looks names up this way (MatchName); the init's
// coldplug matches a device's modalias as the kernel writes it.
func Normalize(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '-':
			b[i] = '_'
		case '[':
			for i < len(b) && b[i] != ']' {
				i++
			}
		}
	}
	return string(b)
}

// MatchName reports whether a module name or alias matches an alias=
// pattern, both compared in normalized form.
func MatchName(pattern, name string) bool {
	return Match(Normalize(pattern), Normalize(name))
}
