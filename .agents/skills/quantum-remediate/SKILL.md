---
name: quantum-remediate
description: Use when the user wants to fix or plan migration for quantum-vulnerable findings from mirasec.
---

# Quantum remediate

Plan and apply post-quantum migration for findings produced by mirasec.

1. Call `get_quantum_readiness` (`scanId`) to get the findings. Use the `scanId` from the earlier scan, or call `list_scans` to find it.
2. Explain each finding's risk:
   - Key exchange: "harvest now, decrypt later". Traffic recorded today can be decrypted once a quantum computer exists.
   - Signatures: signature forgery by a future quantum attacker.
3. Propose a target:
   - Key exchange: hybrid X25519+ML-KEM-768.
   - Signatures: ML-DSA.
   - Symmetric and hash: AES-256 and SHA-384 or stronger.
   - Validate these targets against the user's crypto library and compliance requirements.
4. Edit code only when the user asks. After editing, re-scan with `scan_source` and compare against the previous findings.
