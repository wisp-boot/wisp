#!/bin/sh
# Move wisp's pins forward, all of them at once:
#   - the base image: the amd64 entry of ubuntu:24.04's index as the registry has it now
#   - the apt snapshot the toolchain comes from (default: today 00:00 UTC)
#   - the Go modules: every one to its newest release (go get -u), tidied and vendored, with
#     the Go toolchain of the new pins, in a container built from the new Dockerfile
#   - the govulncheck release the CI workflow installs
# It writes the Dockerfile, .github/workflows/build.yml, go.mod, go.sum and vendor/, and
# builds or tests nothing further: make deb, the CI and make matrix are next.
#
#   sh tools/bump.sh [<snapshot YYYYMMDDTHHMMSSZ>]
#
# Needs curl, jq and docker; DOCKER="sudo docker" where the user is not in the docker group.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
snap=${1:-$(date -u +%Y%m%dT000000Z)}
docker=${DOCKER:-docker}
case $snap in [0-9][0-9][0-9][0-9][0-1][0-9][0-3][0-9]T[0-2][0-9][0-5][0-9][0-5][0-9]Z) ;;
*) echo "snapshot: YYYYMMDDTHHMMSSZ, not $snap" >&2; exit 2 ;; esac

tok=$(curl -fsS "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/ubuntu:pull" | jq -r .token)
digest=$(curl -fsS -H "Authorization: Bearer $tok" \
	-H 'Accept: application/vnd.oci.image.index.v1+json' \
	-H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
	https://registry-1.docker.io/v2/library/ubuntu/manifests/24.04 |
	jq -r '.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64" and (.platform.variant // "") == "") | .digest')
echo "$digest" | grep -qx 'sha256:[0-9a-f]\{64\}' || { echo "no single amd64 entry in the index: $digest" >&2; exit 1; }
image=docker.io/library/ubuntu@$digest
vuln=$(curl -fsS https://proxy.golang.org/golang.org/x/vuln/@latest | jq -r .Version)
echo "$vuln" | grep -qx 'v[0-9.]*' || { echo "govulncheck: no version ($vuln)" >&2; exit 1; }

sed -i -e "s|^FROM docker.io/library/ubuntu@sha256:[0-9a-f]*$|FROM $image|" \
	-e "s|^ARG APT_SNAPSHOT=.*|ARG APT_SNAPSHOT=$snap|" "$here/Dockerfile"
sed -i -e "s|^      image: docker.io/library/ubuntu@sha256:[0-9a-f]*$|      image: $image|" \
	-e "s|^      APT_SNAPSHOT: .*|      APT_SNAPSHOT: $snap|" \
	-e "s|^      GOVULNCHECK: .*|      GOVULNCHECK: $vuln|" "$here/.github/workflows/build.yml"

# the toolchain image of the new pins, from a context of just what it needs
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
mkdir "$ctx/tools"
cp "$here/Dockerfile" "$ctx/" && cp "$here/tools/toolchain.sh" "$ctx/tools/"
$docker build -q -t wisp-bump "$ctx" > /dev/null
$docker run --rm -v "$here:/w" -w /w -e HOME=/tmp -e GOTOOLCHAIN=local -e GOFLAGS=-mod=mod \
	-e OWNER="$(id -u):$(id -g)" wisp-bump sh -euc '
	# the toolchain image has no CA certificates (tools/toolchain.sh); the module proxy needs them
	apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates > /dev/null
	go get -u ./...
	go mod tidy
	go mod edit -toolchain=none
	go mod vendor
	go mod verify
	chown -R "$OWNER" go.mod go.sum vendor'
$docker rmi wisp-bump > /dev/null
echo "base image $image"
echo "snapshot   $snap"
echo "govulncheck $vuln"
(cd "$here" && git diff --stat -- go.mod go.sum && git diff -- go.mod)
