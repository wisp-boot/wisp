# Hermetic .deb build on Ubuntu 24.04, with every input pinned:
#   - the base image by digest (the amd64 image of ubuntu:24.04; from the
#     multi-architecture index a host on arm64 would take the arm64 image)
#   - the package archive by snapshot timestamp (snapshot.ubuntu.com), so the Go toolchain
#     (golang-1.NN-go), debhelper and their dependencies are the same versions on every build
#     (tools/toolchain.sh)
#   - the Go dependencies by go.sum, vendored in the tree
#
#   podman build -t wisp-build .
#   podman run --rm -v "$PWD/out:/out" wisp-build
# Result: out/wisp_<version>_amd64.deb, out/SHA256SUMS, out/toolchain.txt (tools/deb.sh)
#
# The CI workflow (.github/workflows/build.yml) builds with the same pins and scripts; it
# repeats the digest and the snapshot and fails when they differ from these.
# To move the pins: tools/bump.sh takes the amd64 digest of ubuntu:24.04 as the registry has
# it now and a snapshot timestamp (YYYYMMDDTHHMMSSZ, default today 00:00 UTC), writes both
# here and in the workflow, and updates the Go modules with the toolchain of the new pins.
# Record them in CHANGELOG.md with the release.
FROM docker.io/library/ubuntu@sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a
ARG APT_SNAPSHOT=20261230T000000Z
ENV DEBIAN_FRONTEND=noninteractive
COPY tools/toolchain.sh /usr/local/lib/wisp/toolchain.sh
RUN APT_SNAPSHOT=${APT_SNAPSHOT} sh /usr/local/lib/wisp/toolchain.sh
WORKDIR /src
COPY . /src
CMD ["sh", "tools/deb.sh", "/out"]
