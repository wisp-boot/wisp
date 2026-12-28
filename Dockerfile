# Hermetic .deb build on Ubuntu 24.04, with every input pinned:
#   - the base image by digest (the multi-architecture index of ubuntu:24.04 as of 2026-09-15)
#   - the package archive by snapshot timestamp (snapshot.ubuntu.com), so golang-go, debhelper
#     and their dependencies are the same versions on every build (tools/toolchain.sh)
#   - the Go dependencies by go.sum, vendored in the tree
#
#   podman build -t wisp-build .
#   podman run --rm -v "$PWD/out:/out" wisp-build
# Result: out/wisp_<version>_amd64.deb, out/SHA256SUMS, out/toolchain.txt (tools/deb.sh)
#
# The CI workflow (.forgejo/workflows/build.yml) builds with the same pins and scripts; it
# repeats the digest and the snapshot and fails when they differ from these.
# To move the pins: `podman pull docker.io/library/ubuntu:24.04` and take the digest from
# `podman image inspect --format '{{index .RepoDigests 0}}'`; choose a snapshot timestamp
# (YYYYMMDDTHHMMSSZ); change both here and in the workflow, and record them in CHANGELOG.md
# with the release.
FROM docker.io/library/ubuntu@sha256:224a1869083a311ef3f13648a154ba79832fbef6364d31493642ca03082da254
ARG APT_SNAPSHOT=20260914T000000Z
ENV DEBIAN_FRONTEND=noninteractive
COPY tools/toolchain.sh /usr/local/lib/wisp/toolchain.sh
RUN APT_SNAPSHOT=${APT_SNAPSHOT} sh /usr/local/lib/wisp/toolchain.sh
WORKDIR /src
COPY . /src
CMD ["sh", "tools/deb.sh", "/out"]
