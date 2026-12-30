#!/bin/sh
# The toolchain of the Debian package build, pinned: every package from the
# Ubuntu archive as it was at one moment (snapshot.ubuntu.com), installed on
# the base image whose digest the Dockerfile names. The Dockerfile (make deb)
# and the CI workflow (.github/workflows/build.yml) both run this, so that a
# commit's package has the same bytes wherever and whenever it is built.
#
#   APT_SNAPSHOT=<YYYYMMDDTHHMMSSZ> sh tools/toolchain.sh
#
# The image's own sources (archive.ubuntu.com, security.ubuntu.com) give the
# archive of the day of the build and are replaced, the security pocket too.
# apt checks the snapshot's InRelease against the Ubuntu archive keyring and
# every file against its hash, as it does for the image's http sources. The
# snapshot service redirects to https, and the image has no CA certificates;
# TLS adds nothing to those checks, so the peer is not verified.
set -eu
: "${APT_SNAPSHOT:?the snapshot timestamp, ARG APT_SNAPSHOT in the Dockerfile}"
# The Go toolchain: one of the versioned golang-1.NN-go packages that Ubuntu
# 24.04 carries in its updates and security pockets, since its golang-go stays
# at 1.22, which upstream no longer maintains. debian/control names the same
# package; go and gofmt of that version are linked into /usr/local/bin.
go=1.26
export DEBIAN_FRONTEND=noninteractive
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
cat > /etc/apt/sources.list.d/snapshot.sources <<EOF
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/$APT_SNAPSHOT/
Suites: noble noble-updates noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
echo 'Acquire::https::snapshot.ubuntu.com::Verify-Peer "false";' > /etc/apt/apt.conf.d/50snapshot
apt-get update
# console-setup's postinst configures a console; in a container it needs its
# debconf answers preseeded (only ckbcomp and xkb-data are used, see tools/mkkeymaps.sh).
printf '%s\n' \
	'console-setup console-setup/charmap47 select UTF-8' \
	'console-setup console-setup/codeset47 select Guess optimal character set' \
	'console-setup console-setup/fontface47 select Fixed' \
	'console-setup console-setup/fontsize-text47 select 8x16' \
	'keyboard-configuration keyboard-configuration/modelcode string pc105' \
	'keyboard-configuration keyboard-configuration/layoutcode string us' \
	'keyboard-configuration keyboard-configuration/xkb-keymap select us' \
	| debconf-set-selections
apt-get install -y --no-install-recommends \
	build-essential debhelper dpkg-dev fakeroot "golang-$go-go" console-setup kbd xkb-data
ln -sf "/usr/lib/go-$go/bin/go" "/usr/lib/go-$go/bin/gofmt" /usr/local/bin/
rm -rf /var/lib/apt/lists/*
