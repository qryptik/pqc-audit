> 📊 **2027 Research Report:** [State of Open-Source Post-Quantum Readiness (200-Repo Empirical Benchmark)](./2027_PQC_READINESS_REPORT.md)


# Qryptik Audit (`qryptik-audit`)

**Zero-Trust Polyglot Post-Quantum Cryptography (PQC) Scanner & Crypto-Agility CLI.**

Audit Python, Go, Rust, TypeScript/JavaScript, Java, C/C++, and Nginx/Envoy TLS configurations against **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, and **CNSA 2.0**—without a single line of source code ever leaving your machine.

## Quick Start

```bash
pip install qryptik-pqc-audit

# 1. Run 100% offline (zero network calls)
qryptik scan . --offline

# 2. Inspect exact anonymized metadata before sending (Zero-Leak Proof)
qryptik scan . --inspect-payload

# 3. Run PQC-encrypted evaluation (Hybrid X25519 + ML-KEM-768) & verify ML-DSA-65 signature
export QRYPTIK_TOKEN='{"payload": {...}, "sig": "..."}'
qryptik scan . --fix --executive-summary
```

## Security & Cryptographic Guarantees
* **Zero Source Code Exfiltration:** Only anonymized primitive metadata (`algo`, `bits`, `context`) and a one-way SHA-256 `repo_fingerprint` leave your machine.
* **Post-Quantum Transport & Attestation:** Client payloads are encrypted with **Hybrid X25519 + ML-KEM-768**; server reports and 5% canary TLS patches are signed with **NIST FIPS 204 ML-DSA-65**.
* **Context-Aware Filtering:** Automatically excludes `test/`, `tests/`, `__mocks__/`, `examples/`, and `vendor/` paths to prevent false-positive fatigue.

## License
MIT License — Copyright (c) 2026 Qryptik
