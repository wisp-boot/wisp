// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"reflect"
	"strings"
	"testing"
)

// The algorithms dm-crypt allocates, as drivers/md/dm-crypt.c derives them
// from a cipher specification.
func TestCipherAlgorithms(t *testing.T) {
	for _, c := range []struct {
		spec string
		want []string
		err  string
	}{
		{"aes-xts-plain64", []string{"xts(aes)"}, ""},
		{"aes:64-xts-plain64", []string{"xts(aes)"}, ""},
		{"serpent-xts-plain", []string{"xts(serpent)"}, ""},
		{"aes-cbc-essiv:sha256", []string{"essiv(cbc(aes),sha256)"}, ""},
		{"aes-cbc-essiv:sha3-256", []string{"essiv(cbc(aes),sha3-256)"}, ""},
		{"xchacha12,aes-adiantum-plain64", []string{"adiantum(xchacha12,aes)"}, ""},
		{"aes-cbc-lmk", []string{"cbc(aes)", "md5"}, ""},
		{"aes-cbc-tcw", []string{"cbc(aes)", "crc32"}, ""},
		{"cipher_null-ecb", []string{"ecb(cipher_null)"}, ""},
		{"aes", []string{"cbc(aes)"}, ""},
		{"aes-plain", []string{"cbc(aes)"}, ""},
		{"capi:xts(aes)-plain64", []string{"xts(aes)"}, ""},
		{"capi:cbc(aes)-essiv:sha256", []string{"essiv(cbc(aes),sha256)"}, ""},
		{"aes-xts", nil, "no IV mode"},
		{"aes-xts-plain65", nil, "IV mode \"plain65\""},
		{"aes-cbc-essiv", nil, "essiv without a hash"},
		{"capi:xts(aes", nil, "no IV mode"},
		{"capi:xts(aes-plain64", nil, "not an algorithm name"},
		{"", nil, "not <cipher>"},
	} {
		got, err := cipherAlgorithms(c.spec)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: err %v, want %q", c.spec, err, c.err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %q %v, want %q", c.spec, got, err, c.want)
		}
	}
}

// The names the kernel would ask modprobe for on the way to an algorithm.
func TestAlgorithmNames(t *testing.T) {
	for alg, want := range map[string]string{
		"xts(aes)":                "crypto-xts(aes) crypto-xts crypto-ecb(aes) crypto-ecb crypto-aes",
		"xts(ecb(aes))":           "crypto-xts(ecb(aes)) crypto-xts crypto-ecb(aes) crypto-ecb crypto-aes",
		"essiv(cbc(aes),sha256)":  "crypto-essiv(cbc(aes),sha256) crypto-essiv crypto-cbc(aes) crypto-cbc crypto-aes crypto-sha256",
		"adiantum(xchacha12,aes)": "crypto-adiantum(xchacha12,aes) crypto-adiantum crypto-xchacha12 crypto-aes crypto-nhpoly1305",
		"lrw(aes)":                "crypto-lrw(aes) crypto-lrw crypto-ecb(aes) crypto-ecb crypto-aes",
		"md5":                     "crypto-md5",
		"foo(bar,baz)":            "crypto-foo(bar,baz) crypto-foo crypto-bar crypto-baz",
	} {
		if got := strings.Join(algorithmNames(alg), " "); got != want {
			t.Errorf("%s: %s, want %s", alg, got, want)
		}
	}
	got, err := cipherLoad([]string{"aes-xts-plain64", "aes-xts-plain64", "serpent-cbc-essiv:sha256"})
	want := "crypto-xts(aes) crypto-xts crypto-ecb(aes) crypto-ecb crypto-aes crypto-essiv(cbc(serpent),sha256) crypto-essiv crypto-cbc(serpent) crypto-cbc crypto-serpent crypto-sha256"
	if err != nil || strings.Join(got, " ") != want {
		t.Errorf("cipherLoad: %q %v", got, err)
	}
	if _, err := cipherLoad([]string{"aes-xts"}); err == nil {
		t.Error("cipherLoad accepted a cipher dm-crypt refuses")
	}
}

// One complete way to the algorithm is enough; what a missing way lacks is named.
func TestAlgorithmServed(t *testing.T) {
	set := func(names ...string) func(string) bool {
		m := map[string]bool{}
		for _, n := range names {
			m[n] = true
		}
		return func(n string) bool { return m[n] }
	}
	for _, c := range []struct {
		name    string
		alg     string
		there   func(string) bool
		ok      bool
		missing []string
	}{
		{"Ubuntu: all built in", "xts(aes)", set("crypto-xts", "crypto-ecb", "crypto-aes"), true, nil},
		{"a direct provider", "xts(aes)", set("crypto-xts(aes)"), true, nil},
		{"ecb(aes) provided directly", "xts(aes)", set("crypto-xts", "crypto-ecb(aes)", "crypto-aes"), true, nil},
		{"no template", "xts(aes)", set("crypto-ecb", "crypto-aes"), false, []string{"crypto-xts"}},
		{"nothing", "xts(aes)", set(), false, []string{"crypto-xts", "crypto-ecb", "crypto-aes"}},
		{"no tweak cipher", "xts(aes)", set("crypto-xts", "crypto-ecb(aes)"), false, []string{"crypto-aes"}},
		{"essiv", "essiv(cbc(aes),sha256)", set("crypto-essiv", "crypto-cbc", "crypto-aes", "crypto-sha256"), true, nil},
		{"essiv without its hash", "essiv(cbc(aes),sha256)", set("crypto-essiv", "crypto-cbc", "crypto-aes"), false, []string{"crypto-sha256"}},
	} {
		ok, missing := algorithmServed(c.alg, c.there)
		if ok != c.ok || !reflect.DeepEqual(missing, c.missing) {
			t.Errorf("%s: %v %q, want %v %q", c.name, ok, missing, c.ok, c.missing)
		}
	}
}
