---
name: quantum-remediate
description: Use when the user wants to fix or plan migration for quantum-vulnerable findings from mirasec.
---

# Quantum remediate

Plan and apply post-quantum migration for findings produced by mirasec.

1. Call `get_quantum_readiness` (`scanId`) to get the findings.
2. Explain each finding's risk:
   - Key exchange: "harvest now, decrypt later". Traffic recorded today can be decrypted once a quantum computer exists.
   - Signatures: signature forgery by a future quantum attacker.
3. Propose a target:
   - Key exchange: hybrid X25519+ML-KEM-768.
   - Signatures: ML-DSA.
   - Symmetric and hash: AES-256 and SHA-384 or stronger.
4. Edit code only when the user asks. After editing, re-scan with `scan_source` and confirm the findings are gone.
