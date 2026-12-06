## TLS Handshake API & Usage

### Overview
The CBOM engine now uses a centralized, modern TLS handshake utility for all endpoint and certificate inspection. This utility enforces global standards (TLS 1.3, AEAD ciphers, ALPN, session resumption, strict validation) and provides a single point for future upgrades (e.g., PQC, custom verification).

### Developer Usage
- Use `ModernTLSConfig(serverName, alpnProtocols, rootCAs, verifyFunc)` to create a strict `*tls.Config` for all outbound TLS connections.
- Use `PerformTLSHandshake(ctx, endpoint, config, timeout)` to perform a handshake and retrieve a `HandshakeResult` struct with negotiated protocol, cipher, ALPN, and certificate chain.
- All endpoint/certificate/cipher logic must use these utilities (see `certificate.go`, `detector.go`, `revocation.go`).

### Extensibility
- Custom certificate verification and pinning can be added via the `verifyFunc` argument to `ModernTLSConfig`.
- The handshake result can be extended with additional fields as needed for compliance or diagnostics.

### JSON Output
- The handshake result is included in the CBOM/report JSON as an **optional** `metadata.properties` entry named `mirasec:tls-handshake` (JSON-encoded value; the CycloneDX 1.6 schema allows no vendor keys at the top level).
- The certificate chain is included as the property `mirasec:certificate-chain`.
- These fields are only present if handshake/certificate data is available and do not affect existing UI or API consumers.

### Example
```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "properties": [
      { "name": "mirasec:tls-handshake", "value": "{\"NegotiatedProtocol\":\"TLS1.3\", ...}" },
      { "name": "mirasec:certificate-chain", "value": "[ ... ]" }
    ]
  }
}
```

### API/Spec Note
No OpenAPI spec change is required: these fields are non-breaking, optional extensions to the CBOM/report JSON and are not part of the required response schema.
CBOM Engine
==============

CBOMEngine is the initial engine implementation for the `mirasec` backend. The engine is
responsible for consuming scan requests and producing CBOM artifacts according to the CycloneDX
standard. Other engines (e.g., SBOMEngine) can be added by implementing the `engine.Engine`
interface.

Getting started
---------------
- Implement the `Engine` interface.
- Add unit tests to cover input processing and expected outputs (CBOM JSON fragments).
- Wire the engine into the ProcessManager so scans are assigned to the correct engine based on
  a scan type or request parameter.
