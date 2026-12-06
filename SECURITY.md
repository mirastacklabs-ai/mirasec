# Security Policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it through GitHub private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Include the version, how to reproduce the problem, and the impact you see.

We aim to acknowledge a report within a few days and to tell you what we plan to do about it. Please give us reasonable time to fix the problem before you disclose it.

## Supported versions

Only the latest release receives security fixes.

## Verifying releases

Release checksums and the container image are signed with Sigstore, and archives, npm tarballs and the image carry SLSA build provenance. See [docs/verify.md](docs/verify.md) for the exact commands.

## Scope notes

- `mirasec serve` has no authentication and binds to `127.0.0.1` by default. Exposing it on other interfaces is your responsibility.
- mirasec reads the folders and git URLs you point it at, and connects to the TLS endpoints you name. Scan only what you own or are authorized to test.
- Detection is rule-based. A scan with no findings is not a guarantee that code is safe.
