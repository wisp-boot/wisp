# wisp

A reproducible initramfs for encrypted root file systems, in one static Go binary.

`wisp build` assembles an initramfs whose bytes are a pure function of a declared manifest and
the files it names: the kernel package's module tree, the firmware and microcode files of their
packages, the `wisp-init` binary and the keymap from the wisp package, and a few small
configuration files the builder generates from `/etc/wisp`, `/etc/crypttab` and the volume layout
of the machine (`--stage` keeps them). Same inputs, same bytes, bit for bit, on any machine. The
hardware of the building machine is not scanned (there is no host-only mode), no binaries are
collected by following shared libraries, no file system times leak into the archive. The archive contains one program, `wisp-init`, which
finds the hardware without udev, opens LUKS2 without cryptsetup, activates a linear logical
volume without lvm2, and hands over to the real system.

The point of reproducibility is that someone who does not trust the machine can still predict
what it should have booted: rebuild the archive from the same public inputs and compare hashes.
The point of one static binary is that there is little to read, little to measure, and nothing
to reach a shell through.

## Status

**Not audited.** wisp has had no independent security audit. It handles the key to your encrypted
disk and decides whether the machine boots, so try it first on a virtual machine or on a machine
you can do without, and keep a way back (see *Install*).

wisp is written with the help of AI, Anthropic's Claude. Every commit so far names the model in its
`Co-Authored-By` line.

Reviews are welcome, above all of `cmd/wisp-init` and `internal/luks`: that code runs before the
root file system is mounted and handles the key.

## How a boot works

1. Mount proc, sysfs, devtmpfs and a tmpfs on `/run`.
2. Load the boot list: the modules that the way to the root needs and that no device asks for,
   as the builder resolved them (device-mapper, the algorithms of the LUKS cipher where they are
   modules, the root file system's driver), with their dependencies. Then coldplug: read every
   `modalias` under `/sys/devices`, match it against the alias patterns of the modules in the
   archive (the kernel's own fnmatch semantics), load the matches with their dependencies, repeat
   until a round loads nothing new. Fallbacks: all storage modules if the container has not
   appeared, all input modules if there is no input device. The boot list, the patterns and the
   dependencies come from the module table `modules.wisp` the builder placed next to the
   modules; the init never opens a module file, the kernel decompresses it in `finit_module`.
3. Wait for the LUKS2 container with the configured UUID.
4. Obtain the key: `none`, `passphrase`, `credential`, or a key provider process.
5. Hash the header's JSON area on the device and compare it with the measured table `luks.tab`
   the builder wrote from it; on a match, recover the volume key from a keyslot as the table
   describes and create the dm-crypt mapping through the device-mapper ioctl. The init never
   parses the header. Replay the recorded volume table over the mapping, if root is on a
   logical volume. Then name the device-mapper devices as udev would: `/dev/mapper/<name>`, a
   symbolic link to `../dm-N` (devtmpfs makes only `/dev/dm-N`), and leave for each the udev
   database record an initramfs with udev leaves behind (`/run/udev/data/b<major>:<minor>` with
   `DM_UDEV_PRIMARY_SOURCE_FLAG=1`), so that the system's udev takes the devices over: their
   `/dev/disk` links, their device units, LVM's activation of the other volumes (swap).
6. Find the root file system by UUID or path, mount it read-only.
7. Move the pseudo file systems, chroot, exec `/sbin/init`.

On any failure the init says why and halts. There is no rescue shell.

## Install (Ubuntu 24.04, Debian 12 and 13)

```
sudo apt install ./wisp_0.6.2_amd64.deb
sudo reboot
```

wisp provides `linux-initramfs-tool` and replaces initramfs-tools, like dracut does. On
first installation it builds the initramfs for the running kernel only; older kernels keep their
previous initrd, which is the way back if wisp does not boot your machine: pick the older kernel
in the boot menu, then `apt install initramfs-tools` (which removes wisp) and
`update-initramfs -u`. An upgrade from one wisp version to the next rebuilds every initramfs wisp
built and leaves the ones another generator made, so that the way back stays.

A machine with a single installed kernel has no such way back: the installation overwrites the
only initrd, and there is no rescue shell. Like every initramfs generator, wisp either boots the
machine or it does not; who wants a way back keeps a copy of `/boot/initrd.img-$(uname -r)` before
installing (GRUB boots it after editing the `initrd` line with `e`), or a rescue medium at hand.

Kernel updates call the hook under `/etc/kernel/postinst.d`, packages that call
`update-initramfs` reach the compatible facade, and packages that activate the
`update-initramfs` dpkg trigger (linux-firmware, kmod, udev, cryptsetup, lvm2, ...)
or change the microcode files reach the package's trigger handler. All are the `wisp`
binary.

initramfs-tools is removed, not purged, when wisp replaces it, so its own kernel hooks stay under
`/etc/kernel/postinst.d` and `/etc/kernel/postrm.d` and call `update-initramfs`, which is wisp.
While apt swaps the two, dpkg reports "dependency problems, but removing anyway" for the packages
that depend on `initramfs-tools | linux-initramfs-tool`, such as the kernel package and
cryptsetup-initramfs; wisp provides the latter in the same run, and `dpkg --audit` finds nothing
afterwards (seen on Debian 12 and 13). cryptsetup-initramfs stays installed and does nothing
without initramfs-tools.
Called from one of them, `update-initramfs` says so and leaves the work to wisp's hook in the same
directory: a kernel installation builds its initramfs once, not twice.

The passphrase prompt uses the keyboard layout from `/etc/default/keyboard`
(`keymap = system`, the default); `keymap = none` keeps the kernel's US table. The
layouts are precompiled at package build (`tools/mkkeymaps.sh`), one file per XKB
layout and variant under `/usr/share/wisp/keymaps`, so the initramfs carries a byte
copy of a package file.

## Checking

`wisp check` answers whether every installed kernel has the initramfs a build would give now. A
build is a pure function of its inputs, so the check builds again, in memory, and compares with
the image under `/boot` entry by entry. It writes nothing. One line per finding:

```
7.0.0-44-generic: ok: /boot/initrd.img-7.0.0-44-generic is what a build gives now
7.0.0-43-generic: stale: /boot/initrd.img-7.0.0-43-generic is older than the system: 12 firmware entries differ from what a build gives now; update-initramfs -u -k 7.0.0-43-generic rebuilds it
7.0.0-44-generic: problem: the LUKS header changed after the image was built (etc/wisp/luks.tab differs); wisp-init compares the two and halts; update-initramfs -u -k 7.0.0-44-generic rebuilds it
dpkg: problem: linux-image-6.8.0-151-generic is half-configured; dpkg --configure -a finishes what it can
```

A *problem* is what the next boot or the next update would trip over: a kernel without an
initramfs; an image that cannot be read; a LUKS table that no longer matches the header (a keyslot
was added or removed, and wisp-init compares the two and halts); a volume table that no longer
matches the root volume (it was extended or moved); a configuration built for another root or key
source; a key provider's configuration that changed; a build that fails now, as the next kernel
hook will; a kernel package, or wisp itself, that dpkg has not finished configuring. *Stale* is
every other difference (firmware, microcode, modules, the keymap, the init of an earlier wisp):
the image is older than the system and boots as it did. That is the normal state of every kernel
but the newest after a firmware update, because the trigger rebuilds the newest only. An image
another generator made is named and left alone. The exit status is 1 when there is a problem,
0 otherwise; `-v` lists every entry that differs.

The package runs the check by itself: `wisp-check.timer` once a day, and `wisp-check.path` after
every package run (it watches dpkg's status file, and the check waits until dpkg and apt have let
go of their locks). A problem leaves `wisp-check.service` failed and is logged with error
priority: `systemctl --failed`, `journalctl -u wisp-check -p err`. Nothing is repaired
automatically, and showing the state on a desktop is left to whatever watches failed units.

## Configuration

Everything lives under `/etc/wisp`; none of the files is required for a standard installation
(LUKS2 with a linear logical volume, or LUKS2 with the root file system inside, or no
encryption at all). See `wisp.conf(5)` for the full reference.

`/etc/wisp/wisp.conf`, the runtime configuration. The builder completes it from `/etc/crypttab`
and the running system and places the completed copy in the archive, where it is part of the
bytes and therefore of whatever measures them:

```
key        = passphrase   # none | passphrase | credential | <provider name>
luks.uuid  = ...          # from /etc/crypttab when absent
luks.name  = dm_crypt-0   # device-mapper name of the opened container; from the running
                          # system or /etc/crypttab when absent, default root
root       = /dev/mapper/ubuntu--vg-ubuntu--lv
```

`/etc/wisp/modules`, module names and directory selectors (`+dir:kernel/drivers/nvme`,
`-dir:kernel/drivers/usb/gadget`). Without it the selection is, like initramfs-tools' "most", every module of
the kernel except the subtrees that cannot matter before the root file system is mounted
(network, sound, media, staging, InfiniBand, Bluetooth, IIO, hwmon, compute accelerators, hardware
crypto accelerators, USB modems, USB serial adapters and miscellaneous USB drivers, kheaders, ZFS,
VFIO, watchdogs and the old frame buffer drivers, which Ubuntu and udev blacklist, and GPUs: as
in Ubuntu's and Debian's own initramfs, the console before the passphrase runs on the frame buffer
the firmware leaves behind, driven by the built-in simpledrm or efifb, and the real GPU driver
comes with the system). A module from an excluded subtree that a selected module depends on is
placed too, but loads only with that module, never for a device of its own. The firmware files the selected modules name are placed too (symlinks kept, one
copy per file), and the CPU microcode from the amd64-microcode and intel-microcode packages is
prepended as the uncompressed early cpio the kernel's loader expects. On Ubuntu 24.04's 7.0
kernel that is about 3050 modules and an initrd of about 76 MB, 22 MB of which is the microcode;
`firmware = none` and `microcode = none` in wisp.conf leave them out. On Debian's kernels it is
about 1600 to 1700 modules and an initrd of 54 to 58 MB; Debian 12 does not compress its modules,
so its archive unpacks to about 160 MB. The unpacked initramfs stays in memory after the switch to
the root file system, since wisp-init does not delete it yet (about 90 MB on Ubuntu, 180 MB on
Debian 12). The coldplug honours the `blacklist` lines of modprobe's configuration in `/etc`,
`/usr/local/lib`, `/lib` and `/usr/lib/modprobe.d`, a file masking one of the same name in a later
directory (not `/run/modprobe.d`, which is state of the running system); the boot list is not
filtered. Modules are loaded at boot only when hardware
matches, so declaring many costs archive size and early-boot memory, not time.

The exception is the boot list: what the way to the root needs and no device asks for, so that the
kernel would request it from a modprobe the initramfs does not have. The builder names it in the
manifest's `[load]` section, as the kernel would ask for it: the crypto algorithms of the LUKS
segment's cipher (for `aes-xts-plain64`: `crypto-xts(aes)`, `crypto-xts`, `crypto-ecb(aes)`,
`crypto-ecb`, `crypto-aes`) and the root file system's driver (`fs-ext4`). With `root` set in wisp.conf
the type is that of the named device; when the builder cannot read it, the list holds the drivers
of ext4, xfs and btrfs. The build resolves each
name to a module of the archive by its `alias=` patterns, or to nothing when the kernel has it
built in; of several modules it takes the generic one over the one for a CPU feature
(`crc32c_generic`, not `crc32c_intel`), which the coldplug loads anyway where the CPU has the
feature. dm_mod and dm_crypt head every list. wisp-init loads the list, with dependencies and
softdeps, before the coldplug. On Ubuntu's 7.0 kernel it is `dm_crypt`, plus `xfs` or `btrfs` for such a root; on
Debian 12 `dm_mod dm_crypt xts ecb ext4`. Softdeps that name an alias (ext4 asks for
`crypto-crc32c`) are resolved the same way when the module table is written.

A module asked for by name must be there with all its dependencies, or the build refuses. A
module that a directory selector takes in and that the kernel's tree cannot load, because a
dependency is neither a module nor built in, is left out and named in the build's output; nothing
is pulled in on its behalf. Kernel packages do ship such modules: Ubuntu's linux-modules carries
v4l2loopback while its videodev is in linux-modules-extra, which a kernel installed as a mere
dependency comes without.

`/etc/wisp/lvm.tab`, the device-mapper table of the root logical volume. Recorded from the
running system when absent. Rebuild the initramfs after resizing the root volume.

`/etc/wisp/luks.tab`, the container's keyslots, digests and segments as the builder read them
from the LUKS2 header, with the SHA-256 of the header's JSON area. At boot the init hashes the
header and compares; it does not parse it. **After any change to the header — `luksAddKey`,
`luksChangeKey`, `luksKillSlot`, `luksConvert`, a new PBKDF setting — rebuild the initramfs**
(`update-initramfs -u`), or the next boot halts with "header changed since the initramfs was
built" instead of a passphrase prompt. `wisp luks-tab <device>` prints the table.

## Key sources

| `key =`      | what happens at boot                                                                     |
|--------------|------------------------------------------------------------------------------------------|
| `none`       | no LUKS; the root file system is mounted directly                                        |
| `passphrase` | asked on the console, three attempts                                                     |
| `credential` | read from `/.extra/credentials/cryptsetup.passphrase`, a file a pre-kernel stage may append to the initramfs as an extra cpio (the systemd-stub convention); missing file: passphrase prompt |
| `<name>`     | the executable `/usr/lib/wisp/key/<name>` with `/etc/wisp/key/<name>/` as its configuration, both placed in the archive by the builder |

A key provider runs once, with the console on file descriptors 0 to 2 and a pipe on descriptor
3 into which it writes the raw key bytes. Its exit status distinguishes a wrong secret, a state
mismatch, missing hardware and a user abort. The provider owns everything sensitive it computes
and has ended before the container is opened. The protocol is in `wisp.conf(5)`.

## Building and verifying

`make` and `make test` need Go 1.26 or newer (`go.mod`); the package build brings its own.

```
make            # build/wisp-init and build/wisp
make test       # unit tests; the root-only tests are opt-in: WISP_DM_TEST=1, WISP_LVM_TEST=1
make matrix     # the default module selection against Ubuntu's kernel packages (needs network)
make deb        # the Debian package in a container (podman), with SHA256SUMS
```

To verify an initramfs on another machine, take the manifest and the generated files from the
machine that built it (`wisp manifest --stage <dir>` writes both; use the same absolute `<dir>` on
both machines, because the manifest names the generated files by path), install the same versions
of the kernel packages, of wisp and, unless `firmware = none` and `microcode = none`, of
linux-firmware, amd64-microcode and intel-microcode, and run
`wisp build --manifest <dir>/manifest --compress none` there. The uncompressed archives must be
byte-identical; `wisp build` prints their SHA-256. The manifest does not record package versions
yet: which versions went in is for the two sides to agree on. The module resolution reads
each module's own `.modinfo` section and never `modules.dep`, so it does not depend on the
depmod version of either machine; the module table in the archive is derived from the same
fields, and its boot list from the manifest's `[load]` section, so both are part of the
reproduced bytes.

Releases are built with `GOFLAGS=-mod=vendor -trimpath`, `CGO_ENABLED=0` and
`-ldflags "-s -w -buildid="` from the vendored dependencies; with the same Go toolchain the
binaries are byte-identical. Release conditions: the package builds in the container, the
tests pass, and the initramfs built for the current distribution kernel boots to `switch_root`
in a virtual machine. The last point is the guard against upstream changes in module
packaging (a new compression format, a new `.modinfo` field) and belongs in continuous
integration against every new kernel package.

The package build is pinned in the `Dockerfile`: the base image by digest and every package of
the toolchain from one snapshot of the Ubuntu archive, all pockets (`tools/toolchain.sh`). The
build steps are `tools/deb.sh`, which first sets every file's mtime to the date of the changelog
entry, so that the package does not depend on when the tree was checked out. The same commit
gives the same package on any machine and at any later time; the package of v0.5.0, rebuilt from
its tag this way, has its published SHA-256. `tools/bump.sh` moves every pin at once: the base
image to the newest amd64 image of ubuntu:24.04, the snapshot to a given day (today by default),
and every Go module to its newest release, vendored, with the Go toolchain of the new pins. The
Go toolchain is one of the versioned `golang-1.NN-go` packages of Ubuntu 24.04, since its
`golang-go` stays at 1.22. The workflow `.github/workflows/build.yml` builds
with the same pins in Forgejo Actions and GitHub Actions (Forgejo reads `.github/workflows` when a
repository has no `.forgejo/workflows`): every push to main and every pull request (gofmt, go vet,
govulncheck, the package with its tests), every Monday the same against that day's Go
vulnerability database, and for a tag `vX.Y.Z` a draft release with the package,
`SHA256SUMS` and `toolchain.txt` (`tools/release.sh`, for either forge's API), so that the hash
of an independent build can be compared with the one built locally. The job runs on the label
`ubuntu-24.04`; a Forgejo runner needs that label, whatever image it maps it to, since the job
brings its own container.

`make matrix` is the part of that guard that needs no machine to boot. For every kernel series
and flavour (generic, oem) that Ubuntu 22.04 and 24.04 publish, and for every series of Debian 12
and 13 (flavour amd64), `tools/matrix.sh` fetches the newest package with the modules through a
private apt root per suite (the indexes are checked against the archive keyrings; the Debian
keyring is the debian-archive-keyring package of Ubuntu's universe, fetched and checked the same
way; the system's apt is not touched and no root is needed), unpacks it and runs the default
selection against the tree. Ubuntu's linux-modules is tested once as the package alone leaves it
and once with linux-modules-extra on top where the kernel has one; Debian's linux-image holds every
module. A tree passes when the selection resolves with nothing missing, the modules for the way to
an encrypted root on common hardware are in the archive or built in, the rules by which
`wisp build` refuses a kernel find nothing for LUKS2 with `aes-xts-plain64` and ext4 (it
decompresses its own modules, unpacks a zstd initramfs, has devtmpfs, and the driver of ext4 and
the cipher's algorithms are built in or in the boot list), and two builds give the same bytes. The
script reads the archives as they are on the day, so a kernel published tomorrow is covered
tomorrow. It does not boot anything: the hooks, the boot loader and the init on real hardware
remain for the virtual machine.

## Supported layouts

The standard encrypted installation of Ubuntu and of Debian (LUKS2 with a linear logical volume
holding ext4), LUKS2 with the root file system directly inside, a root file system without
encryption on a plain partition. The root file system is ext4, xfs or single-device btrfs mounted
without options (the default subvolume); its driver is built into the kernel or a module that
wisp-init loads from the boot list (xfs and btrfs on Ubuntu's kernels, all three on Debian's). The
LUKS2 segment's cipher is one dm-crypt takes, and its algorithms are built in or modules of the
archive. wisp-init decrypts the keyslots itself, those of `aes-xts-plain64` (cryptsetup's default);
the builder leaves other keyslots out of the LUKS table and says so: their passphrases do not open
the container at boot.
Not supported in this release: LUKS1, software RAID, multi-device btrfs, a btrfs root that needs
`subvol=` (there are no root mount options yet; Ubuntu's btrfs installation uses `@`), LUKS on a
logical volume, LVM without LUKS, striped, thin or RAID logical volumes, resume from hibernation,
network root, LUKS2 with integrity protection (`cryptsetup --integrity`). Unsupported layouts are
rejected by `wisp build`, before a reboot.

`wisp build` also refuses a kernel that could not boot from the initramfs it would get, and
leaves the previous image in place: compressed modules when the kernel does not decompress them
(wisp-init hands a module file to the kernel as it is); a kernel without initramfs, zstd or
devtmpfs support; a key source without `dm_mod` and `dm_crypt` in the selection or built in;
a root file system whose driver is neither built in nor in the boot list; a LUKS cipher of which
one algorithm can be had neither from the kernel nor from the boot list (for `aes-xts-plain64`:
a module for xts(aes), or the templates xts and ecb with aes). The kernel's configuration is read from
`/boot/config-<version>`, what is built in from the tree's `modules.builtin` and under which
names from its `modules.builtin.modinfo`; a rule whose source is absent is skipped, and a
hand-written manifest is judged by the kernel rules only.

## Layout of the repository

```
cmd/wisp-init/     the /init: coldplug, key sources, LUKS, volumes, root, switch_root
cmd/wisp/          the builder, the check, update-initramfs facade and kernel hooks
internal/kmod/     .modinfo reader and module decompression (zstd, xz, gzip) in pure Go (builder only)
internal/modtab/   the module table modules.wisp (what the init knows about the modules) and the alias matcher
internal/initrd/   manifest, deterministic cpio, module resolution, boot list, build
internal/luks/     LUKS2 volume-key recovery and device-mapper ioctls
internal/fsprobe/  file system type and UUID from the superblock (init and builder)
internal/luksmeta/ LUKS2 header JSON into the LUKS table (builder only)
internal/lukstab/  the LUKS table luks.tab: what the init knows about the container
tools/             mkkeymaps.sh precompiles the console keymaps at package build; matrix.sh runs the kernel matrix (Ubuntu, Debian)
systemd/           the units that run wisp check daily and after every package run
vectors/           language-neutral test vectors (cpio, module resolution, LUKS2)
debian/            the package
man/               wisp(8), wisp.conf(5), wisp-init(7)
vendor/            pinned dependencies (all BSD or MIT)
```

## License

GPL-2.0-only. The pattern matcher in `internal/modtab/glob.go` is a port of `lib/glob.c`
from the Linux kernel. The LUKS2 code is written from the on-disk format specification.
