// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wisp/internal/modtab"
)

func TestBootProblems(t *testing.T) {
	ubuntu := map[string]string{"MODULE_DECOMPRESS": "y", "BLK_DEV_INITRD": "y", "RD_ZSTD": "y", "DEVTMPFS": "y"}
	without := func(key string) map[string]string {
		c := map[string]string{}
		for k, v := range ubuntu {
			if k != key {
				c[k] = v
			}
		}
		return c
	}
	// mods gives table records: "key alias alias ..."
	mods := func(specs ...string) []modtab.Module {
		var out []modtab.Module
		for _, s := range specs {
			f := strings.Fields(s)
			out = append(out, modtab.Module{Key: f[0], Aliases: f[1:]})
		}
		return out
	}
	// Ubuntu: ext4, dm_mod and the crypto templates built in, dm_crypt a module
	builtin := map[string]bool{"ext4": true, "dm_mod": true, "xts": true, "ecb": true, "aes_generic": true}
	builtinAliases := []string{"fs-ext4", "fs-ext3", "crypto-xts", "xts", "crypto-ecb", "crypto-aes", "aes"}
	emitted := map[string]bool{"dm_crypt": true, "xfs": true, "btrfs": true, "nvme": true}
	ubuntuBoot := mods("dm_crypt")
	luksExt4 := &bootFacts{key: "passphrase", rootFS: "ext4", volumes: true, ciphers: []string{"aes-xts-plain64"}}
	// Debian 12: the generic AES built in, the rest modules
	debBuiltin := map[string]bool{"aes_generic": true}
	debAliases := []string{"crypto-aes", "aes"}
	debEmitted := map[string]bool{"dm_mod": true, "dm_crypt": true, "xts": true, "ecb": true, "ext4": true, "btrfs": true, "crc32c_generic": true}
	debBoot := mods("dm_mod", "dm_crypt", "xts crypto-xts xts", "ecb crypto-ecb ecb", "ext4 fs-ext4 fs-ext3 fs-ext2", "crc32c_generic crypto-crc32c crc32c")
	debBoot050 := mods("dm_mod", "dm_crypt") // what 0.5.0's init loaded by name

	for _, c := range []struct {
		name string
		in   bootInputs
		want []string // a fragment of each expected reason, in order; none: the build goes through
	}{
		{"Ubuntu's encrypted installation", bootInputs{emitted: emitted, compressed: 3000, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: ubuntu, facts: luksExt4, compress: "zstd"}, nil},
		{"no configuration at hand, nothing judged by it", bootInputs{emitted: emitted, compressed: 3000, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, facts: luksExt4, compress: "zstd"}, nil},
		{"compressed modules, no decompression in the kernel", bootInputs{emitted: emitted, compressed: 3000, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: without("MODULE_DECOMPRESS"), facts: luksExt4, compress: "zstd"},
			[]string{"3000 of its modules are compressed"}},
		{"plain modules need no decompression", bootInputs{emitted: emitted, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: without("MODULE_DECOMPRESS"), facts: luksExt4, compress: "zstd"}, nil},
		{"no zstd in the kernel", bootInputs{emitted: emitted, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: without("RD_ZSTD"), facts: luksExt4, compress: "zstd"},
			[]string{"CONFIG_RD_ZSTD"}},
		{"no zstd in the kernel, archive stored", bootInputs{emitted: emitted, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: without("RD_ZSTD"), facts: luksExt4, compress: "none"}, nil},
		{"no initramfs support, no devtmpfs", bootInputs{emitted: emitted, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: map[string]string{"RD_ZSTD": "y"}, facts: luksExt4, compress: "zstd"},
			[]string{"CONFIG_BLK_DEV_INITRD", "CONFIG_DEVTMPFS"}},
		{"a module list without dm_crypt", bootInputs{emitted: map[string]bool{"nvme": true}, builtin: builtin, builtinAliases: builtinAliases, config: ubuntu, facts: luksExt4, compress: "zstd"},
			[]string{"key=passphrase opens LUKS through dm_crypt"}},
		{"no LUKS, no dm needed, no cipher judged", bootInputs{emitted: map[string]bool{"nvme": true}, builtin: map[string]bool{"ext4": true}, builtinAliases: []string{}, config: ubuntu, facts: &bootFacts{key: "none", rootFS: "ext4"}, compress: "zstd"}, nil},
		{"btrfs root, btrfs in the boot list", bootInputs{emitted: emitted, builtin: builtin, builtinAliases: builtinAliases, boot: mods("dm_crypt", "btrfs fs-btrfs"), config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "btrfs", ciphers: []string{"aes-xts-plain64"}}, compress: "zstd"}, nil},
		{"btrfs root, btrfs a module outside the boot list", bootInputs{emitted: emitted, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "btrfs"}, compress: "zstd"},
			[]string{"the root file system is btrfs and its driver btrfs is a module that is not in the boot list"}},
		{"xfs root, xfs neither module nor built in", bootInputs{emitted: map[string]bool{"dm_crypt": true}, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "xfs"}, compress: "zstd"},
			[]string{"the root file system is xfs and the kernel has no driver for it, neither built in nor in the archive"}},
		{"xfs root, xfs built in", bootInputs{emitted: emitted, builtin: map[string]bool{"xfs": true, "dm_mod": true}, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "xfs"}, compress: "zstd"}, nil},
		{"xfs root, built in under its alias only", bootInputs{emitted: emitted, builtin: map[string]bool{"dm_mod": true}, builtinAliases: []string{"fs-xfs"}, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "xfs"}, compress: "zstd"}, nil},
		{"ext2 by its own driver", bootInputs{emitted: emitted, builtin: map[string]bool{"ext2": true, "dm_mod": true}, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "ext2"}, compress: "zstd"}, nil},
		{"a type the rules do not know is not judged", bootInputs{emitted: emitted, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "f2fs"}, compress: "zstd"}, nil},
		{"a root the builder did not record is not judged", bootInputs{emitted: emitted, builtin: builtin, builtinAliases: builtinAliases, boot: ubuntuBoot, config: ubuntu, facts: &bootFacts{key: "passphrase"}, compress: "zstd"}, nil},
		{"a tree without modules.builtin: what is built in is unknown", bootInputs{emitted: map[string]bool{"nvme": true}, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "btrfs", ciphers: []string{"aes-xts-plain64"}}, compress: "zstd"}, nil},
		{"a hand-written manifest: only the kernel is judged", bootInputs{emitted: map[string]bool{"nvme": true}, compressed: 1, builtin: builtin, config: without("MODULE_DECOMPRESS"), compress: "zstd"},
			[]string{"compressed"}},

		{"Debian 12 with the boot list", bootInputs{emitted: debEmitted, builtin: debBuiltin, builtinAliases: debAliases, boot: debBoot, config: ubuntu, facts: luksExt4, compress: "zstd"}, nil},
		{"Debian 12 with what 0.5.0 loaded", bootInputs{emitted: debEmitted, builtin: debBuiltin, builtinAliases: debAliases, boot: debBoot050, config: ubuntu, facts: luksExt4, compress: "zstd"},
			[]string{"ext4 is a module that is not in the boot list", "needs the kernel algorithm xts(aes), and neither the kernel nor the boot list provides crypto-xts, crypto-ecb"}},
		{"ecb built in, xts not loaded", bootInputs{emitted: debEmitted, builtin: debBuiltin, builtinAliases: append([]string{"crypto-ecb"}, debAliases...), boot: mods("dm_mod", "dm_crypt", "ext4 fs-ext4"), config: ubuntu, facts: luksExt4, compress: "zstd"},
			[]string{"provides crypto-xts;"}},
		{"Debian 12 without modules.builtin.modinfo: the cipher is not judged", bootInputs{emitted: debEmitted, builtin: debBuiltin, boot: debBoot050, config: ubuntu, facts: luksExt4, compress: "zstd"},
			[]string{"ext4 is a module that is not in the boot list"}},
		{"serpent, and no serpent anywhere", bootInputs{emitted: debEmitted, builtin: debBuiltin, builtinAliases: debAliases, boot: debBoot, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "ext4", ciphers: []string{"serpent-xts-plain64"}}, compress: "zstd"},
			[]string{"provides crypto-serpent"}},
		{"serpent in the boot list", bootInputs{emitted: debEmitted, builtin: debBuiltin, builtinAliases: debAliases, boot: append(mods("serpent_generic crypto-serpent serpent"), debBoot...), config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "ext4", ciphers: []string{"serpent-xts-plain64"}}, compress: "zstd"}, nil},
		{"a cipher dm-crypt cannot take", bootInputs{emitted: debEmitted, builtin: debBuiltin, builtinAliases: debAliases, boot: debBoot, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "ext4", ciphers: []string{"aes-xts-plain65"}}, compress: "zstd"},
			[]string{"the LUKS segment cannot be mapped"}},
	} {
		got := bootProblems(c.in)
		if len(got) != len(c.want) {
			t.Errorf("%s: %d reason(s) %q, want %d", c.name, len(got), got, len(c.want))
			continue
		}
		for i := range got {
			if !strings.Contains(got[i], c.want[i]) {
				t.Errorf("%s: reason %d is %q, want it to contain %q", c.name, i, got[i], c.want[i])
			}
		}
	}
}

// bootClosure follows the boot list the way the init's loadRec does.
func TestBootClosure(t *testing.T) {
	table := []modtab.Module{
		{Key: "crc32c_generic"},
		{Key: "dm_crypt", Depends: []string{"dm_mod"}},
		{Key: "dm_mod"},
		{Key: "ecb"},
		{Key: "ext4", Depends: []string{"jbd2", "builtin_thing"}, SoftPre: []string{"crc32c_generic"}},
		{Key: "jbd2", SoftPre: []string{"crc32c_generic"}},
		{Key: "nvme"},
		{Key: "xts", SoftPre: []string{"ecb"}, SoftPost: []string{"not_in_table"}},
	}
	var keys []string
	for _, m := range bootClosure(table, []string{"dm_crypt", "xts", "ext4"}) {
		keys = append(keys, m.Key)
	}
	if want := []string{"dm_crypt", "dm_mod", "xts", "ecb", "ext4", "jbd2", "crc32c_generic"}; strings.Join(keys, " ") != strings.Join(want, " ") {
		t.Fatalf("closure %q, want %q", keys, want)
	}
}

func TestProbedAs(t *testing.T) {
	for in, want := range map[string]string{"ext2": "ext4", "ext3": "ext4", "ext4": "ext4", "xfs": "xfs", "btrfs": "btrfs", "overlay": "overlay"} {
		if got := probedAs(in); got != want {
			t.Errorf("probedAs(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestReadKernelConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config-9.9.9-test")
	text := "#\n# Automatically generated file; DO NOT EDIT.\n#\nCONFIG_BLK_DEV_INITRD=y\n# CONFIG_RD_LZ4 is not set\nCONFIG_RD_ZSTD=y\nCONFIG_DM_CRYPT=m\nCONFIG_LOCALVERSION=\"\"\n"
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := readKernelConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg["BLK_DEV_INITRD"] != "y" || cfg["RD_ZSTD"] != "y" || cfg["DM_CRYPT"] != "m" || cfg["RD_LZ4"] != "" {
		t.Errorf("read %v", cfg)
	}
	if _, err := readKernelConfig(p + ".absent"); err == nil {
		t.Error("an absent file was read without an error")
	}
}
