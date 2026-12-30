# Changelog

## 0.6.2 (2026-12-30)

- Go 1.26 instead of 1.22. The package was built with Ubuntu 24.04's `golang-go`, which stays at
  Go 1.22, which upstream has not maintained since February 2025; the current golang.org/x modules
  need Go 1.26. The toolchain is now `golang-1.26-go` (1.26.8) from Ubuntu's updates pocket, from
  the apt snapshot `20261230T000000Z`, on the amd64 image of ubuntu:24.04 of that day
  (`2cdbdced…`). `debian/control` names the same package; `make` and `make test` need Go 1.26.
- Every Go module at its newest release:

  | module | was | now | linked into |
  |---|---|---|---|
  | golang.org/x/crypto | v0.31.0 | v0.62.0 | wisp-init, wisp |
  | golang.org/x/sys | v0.28.0 | v0.51.0 | wisp-init, wisp |
  | golang.org/x/term | v0.27.0 | v0.49.0 | wisp-init, wisp |
  | github.com/klauspost/compress | v1.17.11 | v1.21.0 | wisp |
  | github.com/ulikunitz/xz | v0.5.16 | v0.5.18 | wisp |

  Of the advisories against the old versions none applied: those in x/crypto are in `ssh`,
  `ssh/agent` and `openpgp`, which wisp does not import, the one in x/sys is on Windows;
  klauspost/compress 1.17.11 could panic on crafted zstd frames (fixed in 1.20.2), which the
  builder reads only from the distribution's modules and its own images.
- `tools/bump.sh` moves every pin at once: the base image to the newest amd64 image of
  ubuntu:24.04, the snapshot to a given day, every Go module to its newest release (vendored, with
  the toolchain of the new pins), and the govulncheck release of the workflow. The pins had been
  moved by hand until now, and not since September.
- CI: govulncheck after go vet checks the modules and the standard library against the Go
  vulnerability database of the day, along the calls the code makes; a vulnerability in reachable
  code fails the run, the release of a tag too. On 2026-12-30: none reached, 20 advisories in Go
  1.26.8's `net/http`, `crypto/tls`, `crypto/x509`, `html/template` and `os` on Windows not
  reached. The workflow also runs every Monday.
- Tested: the package builds twice to the same bytes, once without the container cache; `make
  matrix` passes with Go 1.26 on all 16 trees of Ubuntu 24.04's generic and OEM kernels and
  Debian 12's and 13's. Debian 12.15 and 13.8, installed fresh in QEMU with the guided encrypted
  layout, got wisp 0.6.1 from its package and then 0.6.2 as an upgrade: the rebuilt image has the
  same module table and differs only in `/init`, the coldplug matched offline against the VM's
  modaliases loads the same modules, and wisp-init 0.6.2 opens the container (argon2id,
  aes-xts-plain64) and boots the system with swap active, no timeout and no failed unit; `wisp
  check` finds nothing. On the release laptop (Ubuntu 24.04, 7.0.0-56) the 0.6.2 builder gives
  the same files as 0.6.1's image apart from `/init`, packed 120 KB smaller by klauspost/compress
  1.21's zstd encoder; Go 1.26 makes wisp-init 2.56 MB instead of 2.19 MB, so the image stays at
  76.2 MB. With the package installed the laptop booted: the console stays on simpledrm until the
  root file system is mounted, swap is active, no unit failed.
- CI runs on GitHub Actions as well as on Forgejo Actions, from one file: the workflow moved to
  `.github/workflows/build.yml`, which Forgejo reads when a repository has no `.forgejo/workflows`.
  It runs on the label `ubuntu-24.04`, a hosted runner on GitHub; a Forgejo runner needs that
  label, whatever image it maps it to, since the job brings its own container. The job asks for
  `contents: write`, without which GitHub's automatic token may not draft the release.
  `tools/forgejo-release.sh` is `tools/release.sh` and speaks GitHub's release API too
  (attachments as raw bodies to the release's `upload_url`); `RELEASE_API` names another API base,
  such as a GitHub Enterprise server's. Tested against a stand-in of both APIs (a new draft, a
  re-run that replaces the attachments, a published release left alone) and on Forgejo by
  re-running the script on the v0.6.1 draft with the CI's own files, which left the draft as it
  was. Not run on GitHub itself yet.

## 0.6.1 (2026-12-30)

- The GPU driver no longer loads before the passphrase prompt on Ubuntu's 7.0 kernel. GPU drivers
  were meant to stay out of the archive (`-dir:kernel/drivers/gpu` in the default selection), but
  a cutout shaped only the top-level set: xe-vfio-pci, a VFIO variant driver, depends on the xe GPU
  driver, so xe and nine DRM helpers came in as its dependencies, and the coldplug loaded xe for
  the laptop's GPU by xe's own aliases. The screen went dark for two seconds while xe took over
  from simpledrm, and a GPU driver that fails after that takeover, for want of firmware, say,
  leaves the screen dark at the prompt. Now a module that only a dependency brings in from an
  excluded subtree is placed without alias patterns in the module table: it loads with the module
  that needs it and never for a device of its own. Named in `/etc/wisp/modules`, it keeps them.
  The same held for other drivers in excluded subtrees that a selected module depends on: on
  Ubuntu's 7.0 kernel NIC drivers such as mlx5_core and cxgb4 (pulled in by fwctl, vDPA, SCSI and
  iSCSI target drivers), the AMD crypto coprocessor driver ccp (kvm-amd, amdtee) and usb-ljca (its
  GPIO, I2C and SPI drivers); on Ubuntu's 6.11 and 6.14 OEM kernels nine and ten GPU modules. The
  table's format and wisp-init are unchanged. `make matrix` checks now that no module under
  `kernel/drivers/gpu` has alias patterns in the archive's table: so on all 16 trees of Ubuntu
  24.04's generic and OEM kernels and Debian 12's and 13's.
- Default selection: VFIO left out (`kernel/drivers/vfio`). It hands devices to virtual machines,
  nothing before the root file system needs it, it has no hardware aliases, and its variant drivers
  depend on the drivers of the devices they hand over. On Ubuntu's 7.0 kernel the archive loses xe,
  its DRM helpers and the GPU firmware: 3046 modules instead of 3068 and 54 firmware files instead
  of 89, an initrd of 76 MB instead of 84 MB.
- Tested: Debian 12.15 and 13.8, installed fresh in QEMU with the guided encrypted layout, got
  wisp 0.6.0 from its package and then this builder. On both the archive loses only the VFIO
  modules (1623 and 1696 modules, 54 and 58 MB), the coldplug matched offline against the VM's
  modaliases loads the same modules as before, and the system boots from the new image with swap
  active, no timeout and no failed unit; `wisp check` finds nothing. On the release laptop
  (Ubuntu 24.04, 7.0.0-44, Lunar Lake) a build into a scratch file: the offline coldplug no longer
  loads xe, its nine DRM helpers, i2c-algo-bit, cec and rc-core, and nothing else changes. With the
  package installed it booted: the console stays on simpledrm until the root file system is
  mounted, and xe loads in the system, a second after the mount.
- CI: the job runs on the runner label `docker-amd64`, from the amd64 image of ubuntu:24.04 by
  digest (`a61567bd…`), where it took the multi-architecture index until now: a runner on arm64
  would have taken the arm64 image. The v0.6.0 package builds to the same bytes from it
  (`75ee4f6c…`), here and in the runner's Docker on arm64.

## 0.6.0 (2026-12-28)

- Debian 12 and 13. The builder works on Debian's kernel trees as the package unpacks them
  (`/usr/lib/modules` on Debian 13, no `modules.dep`, which wisp never read; uncompressed modules on
  12, xz on 13), and the package installs with Debian's dpkg and apt, as an upgrade from 0.5.0
  too. On a Debian kernel ext4, xts, ecb and crc32c are modules, so 0.5.0 refused to build there
  (its rule that the root file system's driver be built in), and an archive built by hand halted at
  the mount. The guided encrypted installation of Debian 12.15 and 13.8 (LUKS2 with
  `aes-xts-plain64` and argon2id, LVM, ext4, swap on LVM) was installed in QEMU and given the
  newest kernel of its release, then switched to wisp: the installation built the running
  kernel's initramfs and left the newer kernel's to initramfs-tools, an upgrade of wisp left it
  too, the kernel hook built it once on a reinstallation of that kernel, and the newer kernel
  booted with swap active and without a timeout; `wisp check` and `dpkg --audit` found nothing.
  Images: Debian 12 1629 modules, 54 MB; Debian 13 1701 modules, 58 MB.
- **wisp-init changed** (here and in the two entries on device-mapper devices below). It loads the
  boot list from the module table before the coldplug, where it loaded dm_mod and dm_crypt by name
  until now. The boot list is what the way
  to the root needs and no device asks for: dm_mod and dm_crypt, the modules of the LUKS cipher's
  algorithms, the root file system's driver. The kernel would request these from a modprobe the
  initramfs does not have. The builder names them in the manifest's new `[load]` section, as the
  kernel would ask for them (`crypto-xts(aes)`, `crypto-xts`, `crypto-ecb(aes)`, `crypto-ecb`,
  `crypto-aes`, `fs-ext4`), and the build resolves each name to a module of the archive by its
  `alias=` patterns, or to nothing where the kernel has it built in (`modules.builtin.modinfo`);
  of several modules the generic one, not the one for a CPU feature. wisp-init prints the list.
  The alias matcher moved from cmd/wisp-init to internal/modtab, unchanged, so that the builder
  matches with the same semantics.
- With the boot list an xfs or btrfs root boots on Ubuntu's kernels, where their drivers are
  modules (0.5.0 refused them), and ext4 boots on Debian's. dm-crypt with `aes-xts-plain64` no
  longer depends on the coldplug having loaded aesni_intel for the CPU: on a CPU without AES-NI
  the kernel builds xts(aes) from the xts and ecb templates that the boot list brings. Shown in
  QEMU with Debian's 6.1 and 6.12 kernels on a CPU with and one without the aes and sse4.2 flags,
  and with Ubuntu's 7.0 kernel on ext4, xfs and btrfs roots.
- The module table is format 2: `load` records after the module records, in load order, each
  naming a module record. A softdep that names an alias is recorded as the module that serves it,
  resolved the same way: ext4 and jbd2 ask for `crypto-crc32c`, which until now matched no module
  key and was skipped. On Debian's kernels, where crc32c is a module, ext4's metadata checksums
  would have depended on the coldplug loading crc32c_intel for a CPU with SSE4.2; now
  crc32c_generic comes first. The module vector gained crc32c_generic and crc32c-intel, a softdep
  by alias, a `modules.builtin.modinfo` and a `[load]` section, so its bytes changed. An archive of
  0.5.0 keeps its init and table until the upgrade rebuilds it, as it rebuilds every image wisp
  built.
- The manifest is format 2, for the `[load]` section: wisp 0.5.0 refuses a manifest of 0.6.0 by its
  number, not by the section it does not know. A format 1 manifest is read as format 2 without
  `[load]` and written back as format 2; `[load]` in a format 1 manifest is refused.
- `wisp build` refuses a root file system whose driver is neither built in nor in the boot list,
  and a LUKS cipher of which one algorithm dm-crypt allocates can be had neither from the kernel
  nor from the boot list: the algorithm itself, or its template with the inner algorithms
  (cmd/wisp/cipher.go models dm-crypt's cipher specifications, `capi:` included, and the templates
  a dm-crypt cipher can name). The cipher rule is skipped for a tree without
  `modules.builtin.modinfo`. The LUKS table leaves out keyslots whose area is not `aes-xts-plain64`
  (wisp-init decrypts keyslots itself, with AES-XTS only; cryptsetup's default), which until now
  halted the boot when the init tried one; a header without a keyslot the init can decrypt is
  refused, and so are segments with integrity protection (`cryptsetup --integrity`, which needs
  dm-integrity).
- `make matrix` covers Debian: the newest kernel of every series of bookworm and trixie (flavour
  amd64), fetched through private apt roots with the indexes checked against Debian's archive
  keyring, which comes as Ubuntu's debian-archive-keyring package through the Ubuntu-verified root.
  The rules are now checked for LUKS2 with `aes-xts-plain64` and ext4 against the archive's boot
  list, and xfs and btrfs must be in the archive or built in. On 2026-12-27: 18 Ubuntu kernels
  from 5.15 to 7.0 in 27 trees and 3 Debian kernels (6.1 and 6.12 on bookworm, 6.12 on trixie),
  30 trees, none failed. The cloud-amd64 flavour fails the hardware part on purpose (no USB, no
  AHCI) and is left out by default.
- The package build's archive snapshot was never applied. `Acquire::Snapshots` is not apt's
  snapshot option, so apt read the archive of the day of the build, and the security pocket was
  not part of any snapshot. Builds on the release machine reused a toolchain layer from
  2026-09-15 and so matched the pin by chance; a fresh build of the same commit took the archive
  of its day (on 2026-12-27 golang-1.22-go 1.22.2-2ubuntu0.5 instead of 0.4) and gave other
  binaries. `tools/toolchain.sh` now points apt at snapshot.ubuntu.com for every pocket; the pin
  is unchanged (2026-09-14). The package of v0.5.0, rebuilt from its tag that way, has its
  published SHA-256.
- The package no longer depends on the mtimes of the tree it is built from: `tools/deb.sh` sets
  them to the changelog date first. dpkg-deb clamps newer mtimes to that date but keeps older
  ones, so a build from a working tree with old files differed from one from a fresh checkout.
- Continuous integration for Forgejo Actions (`.forgejo/workflows/build.yml`), in the pinned
  environment of the Dockerfile: gofmt, go vet and the package with its tests for every push to
  main and every pull request; for a tag `vX.Y.Z` also a check that debian/changelog says X.Y.Z
  and a draft release with the package, `SHA256SUMS` and `toolchain.txt`
  (`tools/forgejo-release.sh`). The Dockerfile and the workflow share `tools/toolchain.sh` and
  `tools/deb.sh`; `toolchain.txt` names the Go compiler package too.
- LUKS2 with the root file system directly inside, without LVM, halted at boot, since 0.1.0. The
  builder writes the root into wisp.conf as it is mounted, `/dev/mapper/<name>`, and wisp-init made
  `/dev/mapper` entries only after replaying a volume table, which such a system does not have;
  devtmpfs makes only `/dev/dm-N`, so the init waited 30 s for the root and halted. Every boot test
  used LVM. wisp-init now names every device-mapper device once the dm-crypt device and the
  volume exist, and as udev does: `/dev/mapper/<name>` is a symbolic link to `../dm-N`, where it was
  a block device node with mode 0600, which kept udev from making its own link in the booted
  system.
- The booted system's udev takes over the device-mapper devices wisp-init activates. wisp-init
  leaves for each the udev database record an initramfs with udev leaves behind
  (`/run/udev/data/b<major>:<minor>` with `DM_UDEV_PRIMARY_SOURCE_FLAG=1`). Without it the
  device-mapper rules (`55-dm.rules`) disabled the devices at the coldplug: no `/dev/disk/by-id`
  links, `SYSTEMD_READY=0` (the device unit of the root stayed "tentative"), and no LVM
  autoactivation, so the other volumes of the volume group did not come up. On Debian's guided
  installation that is the swap volume: every boot waited 90 s for it and went on without swap. In
  QEMU on Debian 12 and 13, userspace took 1 min 30 s before this change and 1.5 to 2 s after it,
  with swap active and the devices' udev properties as initramfs-tools leaves them. Ubuntu's
  installation, with a swap file, had the same disabled devices without a visible effect. wisp-init
  also says now when moving `/proc`, `/sys`, `/dev` or `/run` into the root fails.
- `root` set in wisp.conf without `rootfstype` left the root file system's driver out of the boot
  list, and `wisp build` did not refuse: the builder took the type only from the running root
  when it filled in `root` itself. Where the driver is a module (ext4 on Debian, xfs and btrfs on
  Ubuntu) the boot halted at the mount. The builder now takes the type of the root `root` names:
  the running root's type when it is that device (by path or UUID), else the type in the device's
  superblock; when it cannot read the device, the boot list holds the drivers of ext4, xfs and
  btrfs. The superblock probe moved from cmd/wisp-init to internal/fsprobe, unchanged, so that
  builder and init read the same fields.
- With more than one container in `/etc/crypttab` the builder took the first LUKS entry for
  `luks.uuid`, and the name of the running root's dm-crypt device for `luks.name`. A data disk
  listed before the root's container was opened under the root's name at boot, and the boot
  halted; with an unencrypted root and an encrypted disk in crypttab the init asked for that
  disk's passphrase. Since 0.1.0. The builder now takes the container the running root is on: the
  crypttab entry with the name of its dm-crypt device, which has to name the container the device
  was opened from (cryptsetup's device-mapper UUID says which), or without such an entry that
  container. `key` defaults to `passphrase` only when the root is on dm-crypt.
- An upgrade of wisp rebuilt the initramfs of every installed kernel, including those another
  generator made: `update-initramfs -u` built over every image. The first installation builds only
  the running kernel's and leaves the older kernels their initrd as the way back, as README and
  wisp-init(7) say; the first upgrade took that way back. `update-initramfs -u`, which the
  upgrade and the dpkg triggers run, now leaves an image another generator made as it is and says
  so; it builds where wisp built the image, where there is none, and where the image cannot be
  read. `-c` and the kernel hooks build as before.
- The blacklist comes from every directory of modprobe's configuration: `/etc/modprobe.d`,
  `/usr/local/lib/modprobe.d`, `/lib/modprobe.d` and `/usr/lib/modprobe.d`, a file masking one of
  the same name in a later directory, as with modprobe. Until now only `/etc/modprobe.d` counted,
  while Ubuntu's kernel package blacklists its watchdog drivers in `/lib/modprobe.d`
  (`blacklist_linux-hwe-7.0_<version>.conf`, beside `fbdev-blacklist.conf`), so the coldplug could
  load drivers that a boot with initramfs-tools leaves alone. `/run/modprobe.d` is not read: what
  is there is state of the running system, on which neither the initramfs nor `wisp check` should
  depend. The boot list is not filtered (wisp.conf(5)).
- The default module selection leaves out the watchdog drivers (`kernel/drivers/watchdog`) and the
  old frame buffer drivers (`kernel/drivers/video/fbdev`), 120 modules on Ubuntu's 7.0 kernel, none
  of which another module depends on. Ubuntu's kernel package and udev blacklist them: only a
  watchdog daemon should start a hardware watchdog, and a frame buffer driver can take the
  graphics device from the DRM driver. Before the root is mounted neither is of use; the console
  runs on the built-in simpledrm. With the blacklist above they were already kept from
  loading; now they are not in the archive either. The only one with a use there, `xen-fbfront`
  (the graphical console of a Xen guest), goes too.
- The builder reads the modules' `.modinfo` in parallel, one worker per thread. Reading one means
  decompressing the whole module, and xz in pure Go is slow: resolving the default selection
  against Debian 13's tree took 25 to 29 s on the release laptop (8 threads, another process busy
  on one), now 6 to 7 s; Ubuntu's 7.0 tree 2.5 s, now 0.7 s. The result is the same: the walk
  that orders the modules is unchanged and takes what was read ahead. `wisp check` builds every
  kernel's initramfs daily and after every package run.
- `wisp build` says which keyslots it leaves out of the LUKS table, and `wisp check` reports
  them as a note: a passphrase in a keyslot encrypted with anything but `aes-xts-plain64` (made
  with `--keyslot-cipher serpent-xts-plain64`, say) does not open the container at boot, and until
  now nothing said so before the boot.
- `wisp build` flushes the new image to the disk before it renames it over the old one. Only the
  directory was flushed, so after a power loss at the wrong moment a file system other than ext4
  could leave an empty initramfs under the final name.
- Not changed yet: the unpacked initramfs stays in memory after the switch to the root file
  system, as wisp-init deletes nothing before it (about 90 MB on Ubuntu's 7.0 kernel, 180 MB on
  Debian 12, whose modules are not compressed). Planned for 0.6.1: deleting files in PID 1 next
  to the mounted root wants its own release.

## 0.5.0 (2026-12-18)

- `wisp check`: every installed kernel's initramfs is built again, in memory, and compared entry
  by entry with the image under `/boot`; nothing is written. A *problem* (exit status 1) is what
  the next boot or the next update would trip over: a kernel without an initramfs, an image that
  cannot be read, a LUKS table that differs from the header or a volume table that differs from the
  root volume (a keyslot was added, the volume was extended, and nothing rebuilt the initramfs), a
  configuration built for another root or key source, a build that fails now, and a kernel package
  or wisp itself that dpkg left unpacked or half-configured. Every other difference (firmware,
  microcode, modules, the keymap, the init of another wisp version) is *stale* and does not fail
  the check: after a firmware update every kernel but the newest is in that state. An image of
  another generator is named and not compared. `internal/initrd` gained the reader for this:
  `ReadCpio`, the inverse of `WriteCpio`, and `Split`, which takes an image apart into the
  microcode archive and the unpacked main archive.
- The package runs the check: `wisp-check.timer` daily and `wisp-check.path` after every package
  run (it watches dpkg's status file; `wisp check -wait` waits until dpkg and apt have released
  their locks). The service is confined to reading (`ProtectSystem=strict`, a private `/tmp`);
  a problem leaves it failed and is logged with error priority. The kernel package that stayed
  half-configured for three weeks before 0.4.0 would have shown on the day it happened.
- `wisp build` refuses a kernel that could not boot from the initramfs it would get, instead of
  leaving that to the boot: compressed modules without `CONFIG_MODULE_DECOMPRESS`, no
  `CONFIG_BLK_DEV_INITRD`, `CONFIG_RD_ZSTD` (for a zstd archive) or `CONFIG_DEVTMPFS`, a key
  source without `dm_mod` and `dm_crypt` in the selection or built in, and a root file system
  whose driver is not built into the kernel. The last rule states a limit of wisp-init that the
  documentation did not: it loads no file system module. On Ubuntu's kernels xfs and btrfs are
  modules, and a btrfs root halts at "mount ... no such device" (reproduced in a virtual machine
  with 0.4.0); such a root is now refused at build time, and the supported layouts say so. Each
  rule refuses only what is certain to fail, and is skipped when its source
  (`/boot/config-<version>`, `modules.builtin`) is absent: a hook that refuses without cause
  leaves the kernel package half-configured. `make matrix` applies the same rules to every tree.
- Called from the kernel hook that initramfs-tools leaves behind when it is removed and not purged,
  `update-initramfs` leaves the work to wisp's own hook in the same directory. Until now a kernel
  installation built every initramfs twice, once through each hook. Without wisp's hook beside the
  other one it builds as before, so the doubt is resolved towards building twice.
- wisp-init is unchanged.

## 0.4.0 (2026-12-16)

- A kernel whose package ships a module without its dependency no longer fails the build. The
  default selection takes every module under `kernel/`, and Ubuntu's `linux-modules-6.8.0-*-generic`
  carries `kernel/v4l2loopback/v4l2loopback.ko` while its `videodev` is in `linux-modules-extra`. On
  a 6.8 kernel installed without the extra package `wisp build` stopped with "modules neither
  present nor builtin: videodev", the kernel package stayed half-configured and every later apt run
  failed on it. A module that a directory selector takes in and that the tree cannot load is now
  left out and named in the build's output (`wisp resolve` lists them too); nothing is pulled in on
  its behalf. A module asked for by name is still a demand, and the build refuses as before. A tree
  without such a module resolves to the same bytes as before; the module vector gained
  `kernel/fs/orphan.ko`, which must appear in none of the expected files.
- `make matrix`: the default selection resolved and built against the kernel packages of Ubuntu
  22.04 and 24.04, the newest of every series and flavour (generic, oem), fetched through a
  private apt root and unpacked without installing; each tree once as linux-modules alone leaves
  it and once with linux-modules-extra. A tree passes when nothing the selection names is missing,
  the modules for the way to an encrypted root are in the archive or built in, the kernel can
  decompress its modules and a zstd initramfs, and two builds are the same bytes. On 2026-12-16:
  18 kernels from 5.15 to 7.0, 27 trees, none failed; the nine generic trees without
  linux-modules-extra are the ones that stopped the build before the change above. The test
  (`TestMatrix` in cmd/wisp) is opt-in, so `make test` and the package build stay offline.

## 0.3.0 (2026-09-18)

- The LUKS2 header is parsed by the builder, not by the init. `wisp build` reads the header of
  the container (or the detached header) and writes `/etc/wisp/luks.tab`: keyslots, digests and
  segments with every parameter checked against the bounds the init enforces, plus the SHA-256 of
  the header's JSON area. wisp-init hashes the header on the device, compares, and recovers the
  key from the table; `encoding/json` is gone from the init, and the only bytes an attacker can
  write that the init still parses are the 4 KiB binary head (magic, version, size, UUID) and the
  superblock probe. The price: after `luksAddKey`, `luksChangeKey`, `luksKillSlot` or a changed
  PBKDF the initramfs must be rebuilt, or the boot halts with a message saying so. New verb
  `wisp luks-tab`, new vector `vectors/luks/expected.luks.tab`.
- wisp-init checks the provider name with a loop instead of `regexp`, which cost a quarter
  megabyte of binary for one check.
- The archive carries a module table, `lib/modules/<version>/modules.wisp`: for every module its
  `depends=`, `softdep=` and `alias=` patterns as the builder read them from the `.modinfo`
  section, plus the kernel's builtin list. wisp-init reads this one file and no longer opens a
  module before `finit_module`, so it needs neither the `.modinfo` reader nor the zstd, xz and
  gzip decompressors (the binary shrinks by about 450 kB) and spends no boot time decompressing
  thousands of modules. Replaces the pruned `modules.order`. The module vector gained aliases and
  a softdep, so its bytes changed.
- Package: an upgrade from one wisp version to the next rebuilds the initramfs of every installed
  kernel; the first installation still builds only the running kernel's, so that an older kernel
  keeps the way back.

## 0.2.0 (2026-09-17)

- `wisp build` refuses, before a reboot, a btrfs root that is a subvolume (no root mount options
  yet), a provider name or file that wisp-init would halt on, and archive entries that do not
  fit the newc format or whose parent is not a directory. It recognises the root logical volume
  also when its device-mapper UUID is empty.
- The manifest format carries its number: `format = 1` is the first line, written by
  `wisp manifest` and required by `wisp build --manifest`. Another number, an unknown key,
  an unknown section or a top-level line without `=` is an error, so a reader never builds a
  different archive from a manifest it does not fully understand. A verifier must do the same.
- wisp-init reads a key provider's key into one fixed buffer, so that clearing it reaches every
  copy.
- Documentation: what the archive's bytes depend on, what a verifier needs, the way back with
  one installed kernel; the man pages list the archive's contents as they are.

## 0.1.0 (2026-09-15)

First release.

- `wisp-init`: pure-Go `/init`. Coldplug from `/sys/devices` against the modules' own
  alias patterns, LUKS2 volume-key recovery and dm-crypt mapping without cryptsetup,
  linear logical volume over dm-crypt without lvm2 (recorded table), root by UUID or
  path, switch_root. Key sources: none, passphrase, credential, external key provider
  (protocol 1). Kernel command-line module parameters are passed to finit_module as
  modprobe would. Halts on failure, no shell.
- Default module selection like initramfs-tools' "most": every module except network, sound,
  media, staging, InfiniBand, Bluetooth, IIO, hwmon, kheaders, ZFS and GPUs (the console before
  the passphrase runs on the firmware frame buffer, as in Ubuntu's own initramfs).
- Firmware: the files named by the selected modules are placed under /lib/firmware in the
  archive (`firmware = modules`, the default), symlinks kept so each file is stored once.
  About 78 MB for the default selection on an Ubuntu kernel, microcode included.
- Blacklists from /etc/modprobe.d are honoured by the coldplug (alias matches only).
- Console keyboard layout: every XKB layout and variant is precompiled at package build
  (ckbcomp, loadkeys -b -u; tools/mkkeymaps.sh) into /usr/share/wisp/keymaps; the builder
  copies the system's layout (/etc/default/keyboard) to /etc/wisp/keymap.bin and the init
  loads it with KDSKBENT before the first prompt (`keymap = system | none |
  <layout>[:<variant>]`). The file in the initramfs is a byte copy of a package file.
- The package listens to the `update-initramfs` dpkg trigger and to the microcode
  directories, so firmware and microcode updates rebuild the initramfs as with
  initramfs-tools.
- CPU microcode (`microcode = all`, the default): the amd64-microcode and intel-microcode files
  concatenated into the uncompressed early cpio the kernel's early loader reads, prepended to
  the archive. No selection tool; a pure function of the two packages.
- Manifest keys `firmware` and `microcode` are additions to the manifest format; a verifier
  that reproduces archives must implement them.
- `wisp`: manifest assembly from `/etc/wisp` and `/etc/crypttab`, deterministic newc cpio,
  module resolution from `.modinfo` (no depmod), deterministic zstd, `update-initramfs`
  facade, kernel hooks.
- Debian package replacing initramfs-tools (`Provides: linux-initramfs-tool`).
- Boots the reference laptop (ThinkPad, Ubuntu 24.04, LUKS2 on a linear LVM volume) through
  stock shim and GRUB with Secure Boot enabled; GRUB and the kernel's EFI stub both measure the
  initramfs with the digest the builder printed.
- Hermetic build: ubuntu:24.04 pinned by digest
  `sha256:224a1869083a311ef3f13648a154ba79832fbef6364d31493642ca03082da254`, apt snapshot
  `20260914T000000Z` (golang-go 2:1.22~2build1).
