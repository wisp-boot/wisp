#!/bin/sh
# The Debian package of the tree in the current directory, into <dir>, with
# the toolchain's versions and the package's hash beside it:
#   <dir>/wisp_<version>_amd64.deb, <dir>/SHA256SUMS, <dir>/toolchain.txt
# Run by the Dockerfile (make deb) and by the CI workflow, in the environment
# tools/toolchain.sh sets up. The build is offline: the Go dependencies are
# vendored (GOFLAGS=-mod=vendor in debian/rules).
#
#   sh tools/deb.sh <dir>
set -eu
out=${1:?usage: tools/deb.sh <output directory>}
# Every file of the tree gets the date of the changelog entry as its mtime.
# dpkg-deb clamps newer mtimes to it (SOURCE_DATE_EPOCH) but keeps older
# ones, so the package would otherwise depend on when the tree was checked
# out or last edited. Meant for the build's own copy of the tree (container).
sde=$(dpkg-parsechangelog -STimestamp)
find . -name .git -prune -o -exec touch -h -d "@$sde" {} +
dpkg-buildpackage -us -uc -b
mkdir -p "$out"
cp ../wisp_*.deb "$out/"
dpkg-query -W golang-go 'golang-*-go' debhelper dpkg-dev console-setup kbd xkb-data > "$out/toolchain.txt"
cd "$out" && sha256sum wisp_*.deb > SHA256SUMS && cat SHA256SUMS toolchain.txt
