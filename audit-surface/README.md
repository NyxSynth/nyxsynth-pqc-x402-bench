# NyxSynth Public Security Audit Surface (MIT)

Self-contained cryptographic and formal-verification artifacts mirrored for independent researcher, academic lab, and white-hat review:

- `pqc-sidecar/` — Native Go 1.27 NIST FIPS 203 (ML-KEM-768) + FIPS 204 (ML-DSA-65) + key-committing AES-256-GCM (`GCM2`) sidecar (`CGO_ENABLED=0`).
- `formal-tla/` — TLA+ Byzantine Fault Tolerant consensus safety & liveness specification (`NyxSynthBFT.tla`).

Report security findings responsibly via GitHub Private Vulnerability Reporting (see `SECURITY.md`).
