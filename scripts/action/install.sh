#!/usr/bin/env bash
# Download, verify and unpack the mirasec release binary for this runner.
# Env: MIRASEC_VERSION (tag, "latest" or empty), RUNNER_OS, RUNNER_ARCH, DEST,
#      MIRASEC_REPO (default mirastacklabs-ai/mirasec),
#      MIRASEC_BASE_URL (override of the release download base, for tests),
#      MIRASEC_LATEST_TAG (tests: skip the network lookup of the latest release).
# Trust model: checksums.txt is fetched from the same release as the archive,
# so the check catches corruption and partial uploads, not a compromised
# release. For provenance use cosign/attestation verification (docs/verify.md).
# Prints the binary path on stdout; diagnostics go to stderr.
set -euo pipefail

repo="${MIRASEC_REPO:-mirastacklabs-ai/mirasec}"
dest="${DEST:?DEST is required}"

case "${RUNNER_OS:-}" in
  Linux) os=linux ;;
  macOS) os=darwin ;;
  Windows) os=windows ;;
  *) echo "unsupported runner OS: ${RUNNER_OS:-unset}" >&2; exit 1 ;;
esac
case "${RUNNER_ARCH:-}" in
  X64) arch=amd64 ;;
  ARM64) arch=arm64 ;;
  *) echo "unsupported runner architecture: ${RUNNER_ARCH:-unset} (need X64 or ARM64)" >&2; exit 1 ;;
esac

tag="${MIRASEC_VERSION:-}"
if [[ ! "$tag" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
  # No usable version (empty, "latest", a branch or a commit SHA): newest release.
  if [[ -n "${MIRASEC_LATEST_TAG:-}" ]]; then
    tag="$MIRASEC_LATEST_TAG"
  else
    tag="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest")"
    tag="${tag##*/}"
  fi
  echo "::notice::mirasec version '${MIRASEC_VERSION:-}' is not a release tag; using the latest release (${tag}). Set the 'version' input to pin it." >&2
fi
[[ "$tag" == v* ]] || tag="v${tag}"
ver="${tag#v}"

ext=tar.gz
[[ "$os" == windows ]] && ext=zip
archive="mirasec_${ver}_${os}_${arch}.${ext}"
base="${MIRASEC_BASE_URL:-https://github.com/${repo}/releases/download/${tag}}"

mkdir -p "$dest"
echo "mirasec ${tag}: downloading ${archive}" >&2
curl -fsSL --retry 3 -o "${dest}/${archive}" "${base}/${archive}"
curl -fsSL --retry 3 -o "${dest}/checksums.txt" "${base}/checksums.txt"

want="$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "${dest}/checksums.txt" | head -n1)"
if [[ -z "$want" ]]; then
  echo "checksums.txt has no entry for ${archive}" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "${dest}/${archive}" | awk '{print $1}')"
else
  got="$(shasum -a 256 "${dest}/${archive}" | awk '{print $1}')"
fi
if [[ "$got" != "$want" ]]; then
  echo "checksum mismatch for ${archive}: want ${want}, got ${got}" >&2
  exit 1
fi
echo "checksum ok (${got})" >&2

bin="mirasec"
[[ "$os" == windows ]] && bin="mirasec.exe"
if [[ "$ext" == zip ]]; then
  if command -v unzip >/dev/null 2>&1; then unzip -qo "${dest}/${archive}" -d "$dest"
  elif command -v 7z >/dev/null 2>&1; then 7z x -y "-o${dest}" "${dest}/${archive}" >/dev/null
  else tar -xf "${dest}/${archive}" -C "$dest"; fi
else
  tar -xzf "${dest}/${archive}" -C "$dest"
fi
[[ -f "${dest}/${bin}" ]] || { echo "${bin} not found in ${archive}" >&2; exit 1; }
chmod +x "${dest}/${bin}"
echo "${dest}/${bin}"
