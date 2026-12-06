# Deadline profiles

`--profile <id>` (CLI) and the `profile` parameter of `get_quantum_readiness` (MCP) show the migration deadline that a government instrument sets for each quantum-vulnerable public-key finding. Dates are as stated by each instrument, retrieved 2026-12-06. Not legal advice; check the source for your obligations.

```bash
mirasec scan source . --profile us-eo14412
mirasec scan source . --format sarif --profile uk-ncsc --out mirasec.sarif
```

Only quantum-vulnerable public-key findings (the Shor class: RSA, ECDSA, ECDH, Ed25519, DH and similar) get a deadline. Symmetric, hash and post-quantum findings show `no deadline in <id>`. The CBOM on stdout is not changed by `--profile`; the deadlines appear in the stderr summary, in SARIF result `properties` (`profile`, `deadline`, `deadlineInstrument`), and in the MCP result.

Where an instrument sets separate dates for key establishment and signatures (NIST IR 8547, Executive Order 14412), mirasec picks the date from the algorithm name (ECDH is key establishment, ECDSA is a signature), then from the asset's usage. When the use is unknown (for example a bare `RSA`), it shows the earlier date.

| Profile id | Instrument | Per-finding date | Scope |
|---|---|---|---|
| `nist-ir8547` | NIST IR 8547 | after 2035 (disallowed; deprecated after 2030) | Deprecate/disallow within NIST standards and guidelines. |
| `us-eo14412` | Executive Order 14412 | key establishment 2030-12-31; signatures 2031-12-31 | Applies to US federal HVAs and high impact systems (excl. NSS). |
| `uk-ncsc` | UK NCSC PQC migration timelines | 2035 | UK NCSC guidance, not law. The per-finding date is the complete-migration date; earlier milestones are discovery by 2028 and highest-priority migrations by 2031. See docs/deadlines.md. |
| `eu` | EU NIS Cooperation Group coordinated roadmap | 2030-12-31 | The per-finding date is the critical-infrastructure date (end of 2030); the press release sets no general completion date. An earlier milestone is to start transitioning by end of 2026. See docs/deadlines.md. |
| `ca-cccs` | CCCS ITSM.40.001 | 2035-12-31 | Applies to non-classified Government of Canada IT systems. The per-finding date is the completion date for remaining systems; earlier milestones are the departmental plan (April 2026) and high-priority systems (end of 2031). See docs/deadlines.md. |

## Sources and quotes

Each quote is copied from the issuer's own page. Retrieved 2026-12-06.

### nist-ir8547: NIST IR 8547

Source: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf

- Key establishment, Table 4: "Deprecated after 2030" and "Disallowed after 2035".
- Digital signatures, Table 2: "Deprecated after 2030" and "Disallowed after 2035".
- Scope: "NIST will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035."

### us-eo14412: Executive Order 14412

Source: https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/

- Key establishment, 2030-12-31: "transition all HVAs and high impact systems to use PQC for key establishment by December 31, 2030;"
- Digital signatures, 2031-12-31: "transition all HVAs and high impact systems to use PQC for digital signatures by December 31, 2031;"
- CISA CBOM guidance, within 270 days of 2026-06-22: "Within 270 days of the date of this order, the Secretary of Homeland Security, through the Director of CISA, and in coordination with the Director of NIST, shall release public guidance describing the agencies' considered view as to the minimum elements for a cryptographic bill of materials."

### uk-ncsc: UK NCSC PQC migration timelines

Source: https://www.ncsc.gov.uk/guidance/pqc-migration-timelines

- By 2035, complete migration: "Complete migration to PQC of all your systems, services and products"
- By 2028, discovery: "Carry out a full discovery exercise (assessing your estate to understand which services and infrastructure that depend on cryptography need to be upgraded to PQC)"
- By 2031, highest-priority migrations: "Carry out your early, highest-priority PQC migration activities"

### eu: EU NIS Cooperation Group coordinated roadmap (press release of 23 June 2025)

Source: https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography

- Critical infrastructure, end of 2030: "At the same time, the protection of critical infrastructures should be transitioned to PQC as soon as possible, no later than by the end of 2030."
- Start, end of 2026: "All Member States should start transitioning to post-quantum cryptography by the end of 2026."

### ca-cccs: CCCS ITSM.40.001 (Government of Canada)

Source: https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001

- Remaining systems, end of 2035: "End of 2035: Completion of PQC migration of remaining systems"
- High-priority systems, end of 2031: "End of 2031: Completion of PQC migration of high priority systems"
- Departmental plan, April 2026: "April 2026: Develop an initial departmental PQC migration plan"

Dates are as stated by each instrument, retrieved 2026-12-06. Not legal advice; check the source for your obligations.
