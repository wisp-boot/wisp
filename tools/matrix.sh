#!/bin/sh
# The kernel matrix (make matrix): wisp's default module selection against the
# kernel packages of Ubuntu's and Debian's releases, away from any machine
# that runs them. For every kernel series and flavour of the given suites the
# newest package with the modules is fetched and unpacked (dpkg-deb -x, no
# maintainer script runs), and cmd/wisp's TestMatrix resolves and builds
# against that tree. Ubuntu: linux-modules, once as the package alone leaves
# it and once with linux-modules-extra on top where the kernel has one (a
# kernel that came in as a dependency has no extra package; that tree is the
# one that broke wisp before 0.4.0). Debian: linux-image, which holds every
# module of the kernel.
#
# The packages come through a private apt root per suite under the work
# directory, with the indexes checked against the archive keyrings; the
# system's apt and dpkg are not touched and no root is needed. The Debian
# archive keyring is the debian-archive-keyring package of Ubuntu's universe,
# fetched the same way and checked against the Ubuntu keyring. Needs apt,
# dpkg-deb, go and network access.
#
#   tools/matrix.sh                 all kernels of the suites
#   WISP_MATRIX_SUITES              Ubuntu suites to cover (default: jammy noble)
#   WISP_MATRIX_FLAVOURS            Ubuntu kernel flavours (default: generic oem)
#   WISP_MATRIX_DEBIAN_SUITES       Debian suites to cover (default: bookworm trixie; empty: none)
#   WISP_MATRIX_DEBIAN_FLAVOURS     Debian kernel flavours (default: amd64; cloud-amd64 has no USB
#                                   or AHCI drivers and fails the hardware part of the test by design)
#   WISP_MATRIX_DIR                 work directory (default: build/matrix)
#   WISP_MATRIX_JOBS                kernels in parallel (default: 4)
#   WISP_MATRIX_MIRROR, WISP_MATRIX_SECURITY                 Ubuntu archive URLs
#   WISP_MATRIX_DEBIAN_MIRROR, WISP_MATRIX_DEBIAN_SECURITY   Debian archive URLs
#   WISP_MATRIX_DEBIAN_KEYRING      a Debian archive keyring to use instead of fetching one
#   WISP_MATRIX_APT_OPTS            more apt options, e.g. "-o Acquire::ForceIPv4=true"
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
work=${WISP_MATRIX_DIR:-$here/build/matrix}
suites=${WISP_MATRIX_SUITES:-jammy noble}
flavours=${WISP_MATRIX_FLAVOURS:-generic oem}
jobs=${WISP_MATRIX_JOBS:-4}
mirror=${WISP_MATRIX_MIRROR:-http://archive.ubuntu.com/ubuntu}
security=${WISP_MATRIX_SECURITY:-http://security.ubuntu.com/ubuntu}
keyring=${WISP_MATRIX_KEYRING:-/usr/share/keyrings/ubuntu-archive-keyring.gpg}
dsuites=${WISP_MATRIX_DEBIAN_SUITES-bookworm trixie}
dflavours=${WISP_MATRIX_DEBIAN_FLAVOURS:-amd64}
dmirror=${WISP_MATRIX_DEBIAN_MIRROR:-http://deb.debian.org/debian}
dsecurity=${WISP_MATRIX_DEBIAN_SECURITY:-http://security.debian.org/debian-security}
dkeyring=${WISP_MATRIX_DEBIAN_KEYRING:-}

# apt against the private root of one suite
apt_in() {
	root=$work/apt-$1; tool=$2; shift 2
	"$tool" -o Dir="$root" -o Dir::State::status="$root/var/lib/dpkg/status" -o Debug::NoLocking=1 \
		-o APT::Architecture=amd64 -o APT::Architectures::=amd64 -o Acquire::Languages=none \
		-o APT::Sandbox::User="$(id -un)" ${WISP_MATRIX_APT_OPTS:-} "$@"
}

# a private apt root for one suite: the directories, the sources (stdin)
apt_root() {
	root=$work/apt-$1
	mkdir -p "$root/etc/apt/apt.conf.d" "$root/etc/apt/preferences.d" "$root/var/lib/apt/lists/partial" \
		"$root/var/cache/apt/archives/partial" "$root/var/lib/dpkg"
	: > "$root/var/lib/dpkg/status"
	cat > "$root/etc/apt/sources.list"
	apt_in "$1" apt-get -qq update || { echo "matrix: apt update for $1 failed" >&2; exit 1; }
}

# one kernel: fetch, unpack, test the tree (Ubuntu: without and with linux-modules-extra)
if [ "${1:-}" = --one ]; then
	suite=$2; v=$3; extra=$4; distro=${5:-ubuntu}
	dl=$work/dl/$suite-$v; tree=$work/tree/$suite-$v
	rm -rf "$dl" "$tree"; mkdir -p "$dl" "$tree"
	run() { # variant
		res=$work/res/$suite-$v-$1
		mods=$tree/lib/modules/$v
		[ -d "$mods" ] || mods=$tree/usr/lib/modules/$v
		rm -f "$res.sum"
		if WISP_MATRIX_TREE=$mods WISP_MATRIX_CONFIG=$tree/boot/config-$v WISP_MATRIX_INIT=$here/build/wisp-init \
			WISP_MATRIX_REPORT=$res.sum TMPDIR=$work/tmp "$work/matrix.test" -test.run '^TestMatrix$' -test.v > "$res.log" 2>&1
		then status=ok; else status=FAIL; fi
		sum=$(cat "$res.sum" 2>/dev/null || grep -m1 -E '^ +matrix_test.go' "$res.log" | sed 's/^ *matrix_test.go:[0-9]*: //')
		printf '%s\t%s\t%s\t%s\t%s\n' "$status" "$suite" "$v" "$1" "${sum:-see $res.log}" > "$res.txt"
	}
	fetch() { # package
		(cd "$dl" && apt_in "$suite" apt-get download "$1" > /dev/null 2>&1) && dpkg-deb -x "$dl"/"$1"_*.deb "$tree"
	}
	if [ "$distro" = debian ]; then
		if fetch "linux-image-$v"; then run image
		else printf 'FAIL\t%s\t%s\timage\tlinux-image-%s could not be fetched\n' "$suite" "$v" "$v" > "$work/res/$suite-$v-image.txt"; fi
	elif fetch "linux-modules-$v"; then
		run base
		if [ "$extra" = 1 ]; then
			if fetch "linux-modules-extra-$v"; then run extra
			else printf 'FAIL\t%s\t%s\textra\tlinux-modules-extra-%s could not be fetched\n' "$suite" "$v" "$v" > "$work/res/$suite-$v-extra.txt"; fi
		fi
	else
		printf 'FAIL\t%s\t%s\tbase\tlinux-modules-%s could not be fetched\n' "$suite" "$v" "$v" > "$work/res/$suite-$v-base.txt"
	fi
	rm -rf "$dl" "$tree"
	exit 0
fi

[ -r "$keyring" ] || { echo "matrix: $keyring is missing (package ubuntu-keyring)" >&2; exit 1; }
[ -x "$here/build/wisp-init" ] || { echo "matrix: build/wisp-init is missing, run make first" >&2; exit 1; }
rm -rf "$work/res" "$work/dl" "$work/tree" "$work/tmp"
mkdir -p "$work/res" "$work/tmp"
(cd "$here" && CGO_ENABLED=0 GOFLAGS="-mod=vendor -trimpath" go test -c -o "$work/matrix.test" ./cmd/wisp)

# per suite: a private apt root, then the newest ABI of every series and flavour
: > "$work/kernels"
for suite in $suites; do
	{
		echo "deb [arch=amd64 signed-by=$keyring] $mirror $suite main"
		echo "deb [arch=amd64 signed-by=$keyring] $mirror $suite-updates main"
		echo "deb [arch=amd64 signed-by=$keyring] $security $suite-security main"
	} | apt_root "$suite"
	apt_in "$suite" apt-cache pkgnames linux-modules- | awk -v suite="$suite" -v fl="$(echo "$flavours" | tr ' ' '|')" '
		{	n = $0; extra = sub(/^linux-modules-extra-/, "", n)
			if (!extra) sub(/^linux-modules-/, "", n)
			if (n !~ ("^[0-9]+\\.[0-9]+\\.[0-9]+-[0-9]+-(" fl ")$")) next
			if (extra) { hasextra[n] = 1; next }
			split(n, p, /[.-]/); key = p[1] "." p[2] "-" p[5]
			if (!(key in abi) || p[4] + 0 > abi[key]) { abi[key] = p[4] + 0; best[key] = n }
		}
		END { for (k in best) print suite, best[k], (best[k] in hasextra) ? 1 : 0 }' | sort -k2,2V >> "$work/kernels"
done
if [ -n "$dsuites" ] && [ -z "$dkeyring" ]; then
	echo "deb [arch=amd64 signed-by=$keyring] $mirror noble universe" | apt_root keyring
	rm -rf "$work/debian-keyring"; mkdir -p "$work/debian-keyring"
	(cd "$work/debian-keyring" && apt_in keyring apt-get download debian-archive-keyring > /dev/null 2>&1) &&
		dpkg-deb -x "$work"/debian-keyring/debian-archive-keyring_*.deb "$work/debian-keyring" ||
		{ echo "matrix: debian-archive-keyring could not be fetched" >&2; exit 1; }
	dkeyring=$work/debian-keyring/usr/share/keyrings/debian-archive-keyring.gpg
fi
for suite in $dsuites; do
	{
		echo "deb [arch=amd64 signed-by=$dkeyring] $dmirror $suite main"
		echo "deb [arch=amd64 signed-by=$dkeyring] $dmirror $suite-updates main"
		echo "deb [arch=amd64 signed-by=$dkeyring] $dsecurity $suite-security main"
	} | apt_root "$suite"
	# linux-image-6.1.0-59-amd64 (series 6.1, ABI 59), linux-image-6.12.122+deb13-cloud-amd64 (series 6.12)
	apt_in "$suite" apt-cache pkgnames linux-image- | sed 's/^linux-image-//' |
		grep -E "^[0-9]+\.[0-9]+\.[0-9]+(-[0-9]+|\+deb[0-9]+)-($(echo "$dflavours" | tr ' ' '|'))$" |
		awk -v suite="$suite" '{ split($0, p, /[.]/); fl = $0; sub(/^[^-]*-([0-9]+-)?/, "", fl); print p[1] "." p[2] "-" fl, $0 }' |
		sort -k1,1 -k2,2V | awk -v suite="$suite" '{ best[$1] = $2 } END { for (k in best) print suite, best[k], 0, "debian" }' |
		sort -k2,2V >> "$work/kernels"
done
n=$(wc -l < "$work/kernels")
[ "$n" -gt 0 ] || { echo "matrix: no kernel packages found in: $suites" >&2; exit 1; }
echo "matrix: $n kernels from $suites ($flavours) $dsuites ($dflavours)"

xargs -P "$jobs" -L 1 "$0" --one < "$work/kernels"

cat "$work"/res/*.txt | sort -t "$(printf '\t')" -k2,2 -k3,3V -k4,4 | awk -F '\t' '{ printf "%-4s  %-6s %-22s %-5s  %s\n", $1, $2, $3, $4, $5 }'
trees=$(cat "$work"/res/*.txt | wc -l)
failed=$(cat "$work"/res/*.txt | grep -c '^FAIL' || true)
echo "matrix: $trees trees, $failed failed (logs in $work/res)"
[ "$failed" -eq 0 ]
