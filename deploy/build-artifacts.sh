#!/usr/bin/env bash
#
# Build the worker binaries + checksums into deploy/artifacts/, which the
# production Caddy serves at https://<hub>/dist/. Run this before bringing up
# the prod stack (or whenever the worker changes) so the install one-liner is
# self-contained (no GitHub release required).
#
#   ./build-artifacts.sh [VERSION]
#
# Without VERSION, uses the latest git tag (fails when there is none).
#
# Builds worker-rs (Rust) for linux/amd64 + linux/arm64, statically linked
# (musl), cross-compiled with cargo-zigbuild (requires: rustup,
# `pip install ziglang`, `cargo install cargo-zigbuild`).
#
set -euo pipefail

VERSION=""
for arg in "$@"; do
  case "$arg" in
    --*) echo "unknown flag: $arg" >&2; exit 2 ;;
    *) VERSION="$arg" ;;
  esac
done
if [ -z "$VERSION" ]; then
  if ! VERSION="$(git -C "$(dirname "$0")" describe --tags --abbrev=0 2>/dev/null)"; then
    echo "no version given and no git tag found (pass vX.Y.Z or create a tag)" >&2
    exit 1
  fi
  echo "==> no version given, using latest tag ${VERSION}"
fi

if [[ ! "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
  echo "error: version must have the form vX.Y.Z with an optional pre-release suffix (got '${VERSION}')" >&2
  exit 2
fi

if command -v sha256sum >/dev/null 2>&1; then
  SHA256_CMD=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  SHA256_CMD=(shasum -a 256)
else
  echo "error: sha256sum or shasum is required" >&2
  exit 1
fi

here="$(cd "$(dirname "$0")" && pwd)"
out="${here}/artifacts"
rust_dir="$(cd "${here}/../worker-rs" 2>/dev/null && pwd || true)"
mkdir -p "$out"
# Old workers and manifests must not leak into the new checksums; leave
# anything else in the output directory alone. A stale signature is removed.
rm -f "${out}"/huginn-worker-* "${out}"/checksums.txt "${out}"/checksums.txt.minisig

build_rust() {
  [ -n "$rust_dir" ] || { echo "worker-rs/ not found" >&2; exit 1; }
  echo "==> building worker-rs ${VERSION} (musl static: linux/amd64, linux/arm64)"
  export PATH="${HOME}/.cargo/bin:${PATH}"
  command -v cargo >/dev/null || { echo "cargo not found (install rustup)" >&2; exit 1; }
  command -v cargo-zigbuild >/dev/null || { echo "cargo-zigbuild not found (cargo install cargo-zigbuild)" >&2; exit 1; }

  mkdir -p "$out"
  for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-pc-windows-gnu; do
    case "$target" in
      x86_64-unknown-linux-*) os=linux; arch=amd64 ;;
      aarch64-unknown-linux-*) os=linux; arch=arm64 ;;
      x86_64-pc-windows-*)   os=windows; arch=amd64 ;;
    esac
    if [ "$os" = "windows" ]; then
      # mingw-w64 linker (not zig) for the Windows target
      ( cd "$rust_dir" && \
        HUGINN_WORKER_VERSION="$VERSION" cargo build --release --locked --target "$target" )
      cp "${rust_dir}/target/${target}/release/huginn-worker.exe" "${out}/huginn-worker-windows-${arch}.exe"
      chmod 0755 "${out}/huginn-worker-windows-${arch}.exe"
    else
      ( cd "$rust_dir" && \
        HUGINN_WORKER_VERSION="$VERSION" cargo zigbuild --release --locked --target "$target" )
      cp "${rust_dir}/target/${target}/release/huginn-worker" "${out}/huginn-worker-${os}-${arch}"
      chmod 0755 "${out}/huginn-worker-${os}-${arch}"
    fi
  done
}

build_rust

# The manifest covers EVERY asset this script publishes — the Windows binary
# included. A glob limited to the Linux assets produced a checksums.txt that
# the Windows installer could not match against, and the install failed with
# "no checksum entry" on a file that had been downloaded correctly.
( cd "$out" && "${SHA256_CMD[@]}" huginn-worker-* > checksums.txt )

echo "==> artifacts in ${out}:"
ls -1 "$out"
cat "$out/checksums.txt"
echo
echo "==> sign checksums.txt on your workstation. The private key is never on the hub."
echo "    Best: build on the workstation, sign there, then copy deploy/artifacts/ to the hub:"
echo "      scripts/sign-release.sh --file deploy/artifacts/checksums.txt --version ${VERSION}"
echo "    Built on the hub (you then sign what the hub gives you): copy, sign, send back the signature:"
echo "      scp -r user@hub:/path/to/deploy/artifacts deploy/"
echo "      scripts/sign-release.sh --file deploy/artifacts/checksums.txt --version ${VERSION}"
echo "      scp deploy/artifacts/checksums.txt.minisig user@hub:/path/to/deploy/artifacts/"
