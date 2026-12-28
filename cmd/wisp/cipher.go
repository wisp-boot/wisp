// SPDX-License-Identifier: GPL-2.0-only

package main

// The kernel algorithms behind a LUKS2 segment's cipher, and the names under
// which modules provide them.
//
// wisp-init maps the volume with the segment's encryption field as dm-crypt
// takes it (aes-xts-plain64). dm-crypt turns it into a crypto API algorithm
// (xts(aes)) and asks the kernel's crypto API for that. What is not
// registered yet the kernel requests as a module (crypto-xts(aes)), and
// failing that it builds an instance of the template (crypto-xts) over the
// inner algorithms (ecb(aes) and aes, the same way down). Those requests go
// to a modprobe the initramfs does not have. So the builder names all of them
// in the manifest's [load] section (cipherLoad), the build resolves each
// against the tree (internal/initrd.BootList), and wisp-init loads what they
// resolved to before the mapping. Which of the names a kernel needs is not
// decided here: one may be built in, another a module, and some exist nowhere
// (no module calls itself xts(aes): the kernel builds it from the template).
// The preflight rule (cipherServed) asks whether one way to every algorithm
// is complete.
//
// The templates whose inner algorithms are known are those of crypto/ that
// a dm-crypt cipher can name (ecb, cbc, ctr, pcbc, cts, xts, lrw, essiv,
// adiantum); an algorithm of another template is judged by the template and
// its arguments alone.

import (
	"fmt"
	"slices"
	"strings"
)

// cipherAlgorithms returns the crypto API algorithms dm-crypt allocates for
// a mapping with this cipher specification: the data cipher, then what its IV
// generator needs besides. The specification is dm-crypt's
// "<cipher>[:<keycount>]-<chainmode>-<ivmode>[:<ivopts>]" or
// "capi:<algorithm>-<ivmode>[:<ivopts>]" (drivers/md/dm-crypt.c,
// crypt_ctr_cipher_old and _new).
func cipherAlgorithms(spec string) ([]string, error) {
	bad := func(why string) ([]string, error) {
		return nil, fmt.Errorf("cipher %q: %s", spec, why)
	}
	var alg, ivmode, ivopts string
	if rest, ok := strings.CutPrefix(spec, "capi:"); ok {
		i := strings.LastIndexByte(rest, '-')
		if i <= 0 {
			return bad("no IV mode after the algorithm")
		}
		alg = rest[:i]
		ivmode, ivopts, _ = strings.Cut(rest[i+1:], ":")
		if _, _, err := splitAlg(alg); err != nil {
			return bad(err.Error())
		}
	} else {
		parts := strings.SplitN(spec, "-", 3)
		cipher, _, _ := strings.Cut(parts[0], ":") // a key count
		chain := ""
		if len(parts) > 1 {
			chain = parts[1]
		}
		if len(parts) > 2 {
			ivmode, ivopts, _ = strings.Cut(parts[2], ":")
		}
		if chain == "" || chain == "plain" && ivmode == "" {
			chain, ivmode = "cbc", "plain"
		}
		if cipher == "" || strings.ContainsAny(cipher+chain, "() ") {
			return bad("not <cipher>-<chainmode>-<ivmode>")
		}
		if chain != "ecb" && ivmode == "" {
			return bad("no IV mode")
		}
		alg = chain + "(" + cipher + ")"
	}
	out := []string{alg}
	switch ivmode {
	case "", "null", "plain", "plain64", "plain64be", "benbi", "random", "eboiv":
	case "essiv":
		if ivopts == "" {
			return bad("essiv without a hash")
		}
		out[0] = "essiv(" + alg + "," + ivopts + ")"
	case "lmk":
		out = append(out, "md5")
	case "tcw":
		out = append(out, "crc32")
	case "elephant":
		out = append(out, "ecb(aes)")
	default:
		return bad(fmt.Sprintf("IV mode %q is none that dm-crypt knows", ivmode))
	}
	return out, nil
}

// splitAlg splits a crypto API algorithm name into a template and its
// arguments: xts(aes) is "xts", ["aes"]; essiv(cbc(aes),sha256) is "essiv",
// ["cbc(aes)", "sha256"]; aes is "aes", nil.
func splitAlg(alg string) (tmpl string, args []string, err error) {
	open := strings.IndexByte(alg, '(')
	if open < 0 {
		if alg == "" || strings.ContainsAny(alg, "), ") {
			return "", nil, fmt.Errorf("%q is not an algorithm name", alg)
		}
		return alg, nil, nil
	}
	if open == 0 || !strings.HasSuffix(alg, ")") {
		return "", nil, fmt.Errorf("%q is not an algorithm name", alg)
	}
	tmpl, inner := alg[:open], alg[open+1:len(alg)-1]
	depth, start := 0, 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return "", nil, fmt.Errorf("%q is not an algorithm name", alg)
			}
		case ',':
			if depth == 0 {
				args = append(args, inner[start:i])
				start = i + 1
			}
		}
	}
	args = append(args, inner[start:])
	if depth != 0 {
		return "", nil, fmt.Errorf("%q is not an algorithm name", alg)
	}
	for _, a := range args {
		if _, _, err := splitAlg(a); err != nil {
			return "", nil, fmt.Errorf("%q is not an algorithm name", alg)
		}
	}
	return tmpl, args, nil
}

// innerAlgorithms names what an instance of a template needs besides the
// template itself: the algorithms the kernel's crypto/<template>.c
// allocates. known is false for a template not described here.
func innerAlgorithms(tmpl string, args []string) (inner []string, known bool) {
	switch tmpl {
	case "ecb", "cbc", "ctr", "pcbc", "cts", "cfb", "ofb", "xctr":
		return args, true // a block cipher (cts: the skcipher it wraps)
	case "xts":
		// the data skcipher (ecb(<cipher>) when the argument is a bare cipher)
		// and the block cipher for the tweak
		if len(args) != 1 {
			return args, true
		}
		if strings.HasPrefix(args[0], "ecb(") {
			return []string{args[0], strings.TrimSuffix(strings.TrimPrefix(args[0], "ecb("), ")")}, true
		}
		return []string{"ecb(" + args[0] + ")", args[0]}, true
	case "lrw":
		if len(args) == 1 && !strings.HasPrefix(args[0], "ecb(") {
			return []string{"ecb(" + args[0] + ")"}, true
		}
		return args, true
	case "essiv":
		// the skcipher, the hash, and the block cipher inside the skcipher for the IV
		if len(args) != 2 {
			return args, true
		}
		inner = append(inner, args...)
		if _, a, err := splitAlg(args[0]); err == nil && len(a) == 1 {
			inner = append(inner, a[0])
		}
		return inner, true
	case "adiantum":
		// stream cipher, block cipher, and the hash, nhpoly1305 unless named
		if len(args) == 2 {
			return append(append([]string(nil), args...), "nhpoly1305"), true
		}
		return args, true
	}
	return args, false
}

// algorithmNames lists every name under which the kernel would request a
// module on the way to alg, depth-first and each once: the algorithm, its
// template, then the same for the inner algorithms.
func algorithmNames(alg string) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(a string)
	walk = func(a string) {
		add := func(n string) {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		add("crypto-" + a)
		tmpl, args, err := splitAlg(a)
		if err != nil || args == nil {
			return
		}
		add("crypto-" + tmpl)
		inner, _ := innerAlgorithms(tmpl, args)
		for _, x := range inner {
			walk(x)
		}
	}
	walk(alg)
	return out
}

// cipherLoad returns the [load] names for the given segment ciphers.
func cipherLoad(specs []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, s := range specs {
		algs, err := cipherAlgorithms(s)
		if err != nil {
			return nil, err
		}
		for _, a := range algs {
			for _, n := range algorithmNames(a) {
				if !seen[n] {
					seen[n] = true
					out = append(out, n)
				}
			}
		}
	}
	return out, nil
}

// algorithmServed reports whether the kernel can instantiate alg from what
// served says is there (built in, or loaded by wisp-init): something provides
// the algorithm itself, or its template is there and every inner algorithm
// can be instantiated. Otherwise missing names what the template's way still
// lacks.
func algorithmServed(alg string, served func(name string) bool) (ok bool, missing []string) {
	if served("crypto-" + alg) {
		return true, nil
	}
	tmpl, args, err := splitAlg(alg)
	if err != nil || args == nil {
		return false, []string{"crypto-" + alg}
	}
	if !served("crypto-" + tmpl) {
		missing = append(missing, "crypto-"+tmpl)
	}
	inner, _ := innerAlgorithms(tmpl, args)
	for _, x := range inner {
		if ok, m := algorithmServed(x, served); !ok {
			for _, n := range m {
				if !slices.Contains(missing, n) {
					missing = append(missing, n)
				}
			}
		}
	}
	return len(missing) == 0, missing
}
