# Changelog

## Unreleased (v0.1.0)

- CBOMs now validate against the CycloneDX 1.6 JSON schema (checked in tests with the vendored schema).
  - The root carries `bomFormat: "CycloneDX"`.
  - mirasec extras moved from root `x-mirasec-*` keys to `metadata.properties` as `mirasec:*` entries whose values are JSON strings: `mirasec:cryptographic-assets`, `mirasec:quantum-readiness`, `mirasec:file-languages`, `mirasec:tls-handshake`, `mirasec:certificate-chain`. The duplicate `x-mirasec-quantum-properties` was dropped.
  - Component `language` moved to `properties` as `mirasec:language`.
  - Algorithm components use one shared mapping (source and endpoint scans) with only CycloneDX 1.6 enum values: `primitive` (for example `block-cipher`, `ae`, `kem`, `key-agree`, `signature`) and `cryptoFunctions` (for example `sign`, `verify`, `encrypt`, `keyderive`). Ed25519/Ed448 get their OIDs, and post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, Falcon) are mapped.
