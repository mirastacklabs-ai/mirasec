# Verify a release

Every release is built by the `Release` workflow in `mirastacklabs-ai/mirasec`. Nothing is signed with a long-lived key: signatures use Sigstore keyless signing, tied to the workflow's GitHub identity. You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) **v3.x** (releases are signed with cosign v3.1.6, which writes the Sigstore bundle format used here; v2 cannot read it) and, for provenance, the [GitHub CLI](https://cli.github.com/).

Set the version once (replace `v0.1.0`; archives use it without the `v`):

```bash
TAG=v0.1.0
VER=${TAG#v}
IDENTITY='^https://github\.com/mirastacklabs-ai/mirasec/\.github/workflows/release\.yml@refs/tags/v[0-9].*$'
ISSUER=https://token.actions.githubusercontent.com
```

## 1. Release archives: checksum signature

Download the files from the release first (this also works from the release page):

```bash
gh release download $TAG --repo mirastacklabs-ai/mirasec \
  --pattern checksums.txt --pattern checksums.txt.sigstore.json \
  --pattern "mirasec_${VER}_linux_amd64.tar.gz*"
```

Then:

```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"

# stricter: pin the exact tag instead of the regexp
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/mirastacklabs-ai/mirasec/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-github-workflow-ref "refs/tags/$TAG" \
  --certificate-oidc-issuer "$ISSUER"

sha256sum --ignore-missing -c checksums.txt     # macOS: shasum -a 256 --ignore-missing -c checksums.txt
```

## 2. Container image

```bash
cosign verify ghcr.io/mirastacklabs-ai/mirasec:$VER \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER"
```

For a stronger guarantee, resolve the digest once and verify `ghcr.io/mirastacklabs-ai/mirasec@sha256:<digest>`.

## 3. Build provenance (SLSA, GitHub artifact attestations)

Archives, the seven npm tarballs and the image each have a provenance attestation.

```bash
gh attestation verify mirasec_${VER}_linux_amd64.tar.gz --repo mirastacklabs-ai/mirasec
# npm tarball: scoped platform packages are mirastacklabs-mirasec-<os>-<arch>-<ver>.tgz,
# the launcher is mirasec-<ver>.tgz
gh attestation verify mirastacklabs-mirasec-linux-amd64-${VER}.tgz --repo mirastacklabs-ai/mirasec
gh attestation verify oci://ghcr.io/mirastacklabs-ai/mirasec:$VER --repo mirastacklabs-ai/mirasec
```

Add `--signer-workflow mirastacklabs-ai/mirasec/.github/workflows/release.yml` to pin the workflow.

## 4. SBOM

Each archive has an SPDX JSON SBOM (generated with syft), attached to the release next to it:

```
mirasec_${VER}_linux_amd64.tar.gz.sbom.spdx.json
```

It lists the Go modules compiled into the binary. Feed it to any SPDX-aware scanner, for example `grype sbom:./mirasec_${VER}_linux_amd64.tar.gz.sbom.spdx.json`.

The checksum signature in section 1 also covers the SBOMs: `checksums.txt` lists every `.sbom.spdx.json` next to its archive, so verifying `checksums.txt` and running `sha256sum -c` checks the SBOMs too.
