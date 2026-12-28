# Test vectors

Language-neutral inputs with their expected outputs. Every implementation of the
algorithms in this repository, in whatever language, must reproduce these bytes exactly.
The Go tests read them (`go test ./...`); a port in another language is done when it
passes the same files.

Regenerate with `go test ./internal/initrd -update` (needs objcopy) or
`go test ./internal/luks -update` (needs cryptsetup; it formats a new container with random keys
and salts, so every LUKS file changes); commit the result only when the format itself changed
deliberately, and say so in CHANGELOG.md.

## cpio/

`tree/` is a small directory: an executable `init`, `usr/bin/tool`, `etc/cmdline`, and the
symlink `usr/modules -> ../lib/modules`. `expected.cpio` is its reproducible newc archive
with source epoch 0, `expected.sha256` its digest, `expected-epoch-1700000000.sha256` the
digest with the mtime pinned to 1700000000 (a control: the epoch must change the bytes).

## modules/

`9.9.9-test/` is a synthetic `/lib/modules/<version>` tree of tiny ELF64 modules whose
`.modinfo` carries `depends=` and `name=`, some also `alias=` and `softdep=` (built with
objcopy), plus `modules.builtin` and `modules.builtin.modinfo` (the built-in module's aliases).
`manifest` (format 2, stated on its first line; a reader refuses any other number but 1, which is
format 2 without `[load]`, and any key or section it does not know) selects subtrees with cutouts and names a boot list in `[load]`.
`expected.order` is the resolved load order, `expected.modules.wisp` the module table the archive
carries at `lib/modules/<version>/modules.wisp` (format 2: the emitted modules' key, path,
`depends=`, `softdep=` and `alias=`, tab-separated and sorted by key, plus the kernel's builtin list
and the boot list in load order), `expected.cpio` the built initrd (uncompressed, source epoch 0),
`expected.sha256` its digest. ext4's `softdep=pre: crypto-crc32c` names an alias that two modules
carry, the generic `kernel/crypto/crc32c_generic.ko` and `kernel/arch/x86/crypto/crc32c-intel.ko`:
the table records `crc32c_generic`. Of the `[load]` names, `fs-ext4` and `crypto-aes` resolve to
the modules that carry them, `crypto-builtin-thing` to nothing (built in), `crypto-absent` to
nothing (no module, nothing built in); `dm_mod` and `dm_crypt`, which head every boot list, are not
in this tree. The boot list is `ext4 aes`.
The resolution must come from the modules' own `.modinfo`, never from a depmod output.
`kernel/fs/orphan.ko` is selected by `+dir:kernel/fs` but depends on a module the tree neither holds
nor lists as builtin: a directory-selected module in that position is left out, so it appears in none
of the expected files (asked for by name it would fail the build instead).

## luks/

`luks2.img` is a LUKS2 container (aes-xts-plain64, sha256, argon2id with tiny parameters,
reduced metadata and keyslot areas) formatted by cryptsetup with the passphrase in
`passphrase.txt`. `master-key.hex` is the volume key cryptsetup dumped for it;
`segment.txt` lists encryption, sector size, data offset and size. A volume-key recovery
must yield exactly `master-key.hex` from the image and the passphrase, and must reject
`wrong-passphrase.txt`. `expected.luks.tab` is the table a builder derives from the header
(format 1: the SHA-256 of the JSON area and the UUID, then the crypt segments, the digests and
the luks2 keyslots, tab-separated, ids in numeric order, salts and digests in hex); an init
recovers the key from this table alone and only hashes the header to compare.
