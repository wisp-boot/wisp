// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	builtin := map[string]bool{"ext4": true, "dm_mod": true, "xts": true}
	emitted := map[string]bool{"dm_crypt": true, "xfs": true, "btrfs": true, "nvme": true}
	luksExt4 := &bootFacts{key: "passphrase", rootFS: "ext4", volumes: true}

	for _, c := range []struct {
		name string
		in   bootInputs
		want []string // a fragment of each expected reason, in order; none: the build goes through
	}{
		{"Ubuntu's encrypted installation", bootInputs{emitted: emitted, compressed: 3000, builtin: builtin, config: ubuntu, facts: luksExt4, compress: "zstd"}, nil},
		{"no configuration at hand, nothing judged by it", bootInputs{emitted: emitted, compressed: 3000, builtin: builtin, facts: luksExt4, compress: "zstd"}, nil},
		{"compressed modules, no decompression in the kernel", bootInputs{emitted: emitted, compressed: 3000, builtin: builtin, config: without("MODULE_DECOMPRESS"), facts: luksExt4, compress: "zstd"},
			[]string{"3000 of its modules are compressed"}},
		{"plain modules need no decompression", bootInputs{emitted: emitted, builtin: builtin, config: without("MODULE_DECOMPRESS"), facts: luksExt4, compress: "zstd"}, nil},
		{"no zstd in the kernel", bootInputs{emitted: emitted, builtin: builtin, config: without("RD_ZSTD"), facts: luksExt4, compress: "zstd"},
			[]string{"CONFIG_RD_ZSTD"}},
		{"no zstd in the kernel, archive stored", bootInputs{emitted: emitted, builtin: builtin, config: without("RD_ZSTD"), facts: luksExt4, compress: "none"}, nil},
		{"no initramfs support, no devtmpfs", bootInputs{emitted: emitted, builtin: builtin, config: map[string]string{"RD_ZSTD": "y"}, facts: luksExt4, compress: "zstd"},
			[]string{"CONFIG_BLK_DEV_INITRD", "CONFIG_DEVTMPFS"}},
		{"a module list without dm_crypt", bootInputs{emitted: map[string]bool{"nvme": true}, builtin: builtin, config: ubuntu, facts: luksExt4, compress: "zstd"},
			[]string{"key=passphrase opens LUKS through dm_crypt"}},
		{"no LUKS, no dm needed", bootInputs{emitted: map[string]bool{"nvme": true}, builtin: map[string]bool{"ext4": true}, config: ubuntu, facts: &bootFacts{key: "none", rootFS: "ext4"}, compress: "zstd"}, nil},
		{"btrfs root, btrfs a module", bootInputs{emitted: emitted, builtin: builtin, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "btrfs"}, compress: "zstd"},
			[]string{"the root file system is btrfs and btrfs is a module of this kernel"}},
		{"xfs root, xfs neither module nor built in", bootInputs{emitted: map[string]bool{"dm_crypt": true}, builtin: builtin, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "xfs"}, compress: "zstd"},
			[]string{"the root file system is xfs and the kernel has no driver for it built in"}},
		{"xfs root, xfs built in", bootInputs{emitted: emitted, builtin: map[string]bool{"xfs": true, "dm_mod": true}, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "xfs"}, compress: "zstd"}, nil},
		{"ext2 by its own driver", bootInputs{emitted: emitted, builtin: map[string]bool{"ext2": true, "dm_mod": true}, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "ext2"}, compress: "zstd"}, nil},
		{"a type the rules do not know is not judged", bootInputs{emitted: emitted, builtin: builtin, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "f2fs"}, compress: "zstd"}, nil},
		{"a root the builder did not record is not judged", bootInputs{emitted: emitted, builtin: builtin, config: ubuntu, facts: &bootFacts{key: "passphrase"}, compress: "zstd"}, nil},
		{"a tree without modules.builtin: what is built in is unknown", bootInputs{emitted: map[string]bool{"nvme": true}, config: ubuntu, facts: &bootFacts{key: "passphrase", rootFS: "btrfs"}, compress: "zstd"}, nil},
		{"a hand-written manifest: only the kernel is judged", bootInputs{emitted: map[string]bool{"nvme": true}, compressed: 1, builtin: builtin, config: without("MODULE_DECOMPRESS"), compress: "zstd"},
			[]string{"compressed"}},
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
