# NyxSynth (`NYX`) — Standalone Go 1.27 Post-Quantum (`FIPS 203/204`) & HTTP 402 Proof Harness

> **Live Free Tools:** Scan any domain in 1 tap for 2027 PQC & edge readiness on [**NyxGuard**](https://platform.nyxsynth.com/nyxguard) · Try breaking our AI Agent Mandate in [**Agent Arena**](https://platform.nyxsynth.com/arena) · Need a full single-domain 2027 PQC Audit PDF (€49 / $49)? [**Order Instant Audit PDF**](https://buy.polar.sh/polar_cl_yLjFZ83MhYc2rg7tbcLQNmIzGLG5KG3uydK8D2cU1oS)

A tiny, **zero-dependency Go 1.27 standard-library** proof and benchmark repository demonstrating the cryptographic and machine-payment primitives behind **[NyxSynth (NYX)](https://nyxsynth.com/)**:

- **NIST FIPS 204 (`crypto/mldsa`)**: Stateless constant-time `ML-DSA-65` keygen, signing (`3,309 B`), and zero-allocation verification (`1,952 B` public key).
- **NIST FIPS 203 (`crypto/mlkem`)**: End-to-end `ML-KEM-768` key encapsulation round-trip (`1,184 B` ek / `1,088 B` ct / `32 B` shared secret).
- **Key-Committing AES-256-GCM (`GCM2`)**: Domain-separated SHA3-256 key-commitment tag verified in constant time before AEAD decryption.
- **Scoped AI Agent Mandates (`AgentMandate`)**: Offline master `ML-DSA-65` treasury key delegating hard per-TX caps, cumulative spend caps, recipient allowlists, expiry heights, and **instant master-key kill-switch revocation**.
- **Native HTTP 402 (`x402`) Micro-Batching**: Real `net/http` `402 Payment Required` challenge/voucher handler + net-delta voucher compression (`16,545 B` raw 5-voucher signatures → `3,405 B` net commit) with exact integer `uNYX` (`1e-6`) `70/20/10` fee conservation.

> **Scope Note:** This public repository isolates the verifiable post-quantum cryptography and HTTP 402 mandate/settlement logic using pure Go 1.27 stdlib (zero external packages in `go.mod`). NyxSynth's core BFT consensus engine, TLA+ safety proofs, Kuramoto Torpor scheduler, and SymbioticVM node remain in our private repository. Our live 4-validator cluster currently operates in **Public Testnet** mode (`MainnetLaunchGate` governs value-bearing Mainnet).

---

## Quick Start (Requires Go 1.27+)

```bash
git clone https://github.com/NyxSynth/nyxsynth-pqc-x402-bench.git
cd nyxsynth-pqc-x402-bench

# 1. Verify unit tests, HTTP 402 handler, guardrail breaches & kill-switch revocation
go test -v -race ./...

# 2. Run the end-to-end CLI walkthrough
go run ./cmd/demo

# 3. Start a live local HTTP 402 -> ML-DSA-65 voucher -> HTTP 200 server (prints ready-to-run curl commands)
go run ./cmd/server

# 4. Verify the live 4-validator public testnet (add -faucet to generate a PQ wallet & drip 25 NYX)
go run ./cmd/testnet

# 5. Run the pure Go 1.27 FIPS 203/204 + x402 benchmarks
go test -bench='.' -benchmem ./pqc ./x402
```

---

## Measured Go 1.27.3 Benchmarks

Measured directly on `windows/amd64` (`AMD Ryzen 5 7520U`, Go `1.27.3`, zero external dependencies):

| Benchmark | Latency (`ns/op`) | Milliseconds | Allocs/op | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `BenchmarkGCM2SealOpen` | `5,158 ns/op` | **0.005 ms** | `12` | Key-committing AES-256-GCM enc + dec |
| `BenchmarkMLKEM768RoundTrip` | `223,899 ns/op` | **0.224 ms** | `8` | FIPS 203 keygen + encaps + decaps |
| `BenchmarkX402VerifyVoucher` | `246,065 ns/op` | **0.246 ms** | `8` | Signed HTTP 402 voucher verification |
| `BenchmarkMLDSA65Verify` | `247,745 ns/op` | **0.248 ms** | **`0`** | FIPS 204 verify (**0 B/op, 0 allocs/op**) |
| `BenchmarkMLDSA65Keygen` | `415,351 ns/op` | **0.415 ms** | `9` | FIPS 204 `1,952 B` public key |
| `BenchmarkMLDSA65Sign` | `863,554 ns/op` | **0.864 ms** | `2` | FIPS 204 `3,309 B` signature |

*(In our production Python 3.12 stdlib ↔ Go 1.27 persistent IPC sidecar architecture, adding local pipe framing yields `0.371 ms` p50 for `ML-DSA-65 Verify` and `0.612 ms` p50 for `ML-KEM-768 Round-Trip` — see our full write-up below.)*

---

## Repository Layout

```text
.
├── go.mod                  # go 1.27 — zero third-party require lines
├── pqc/
│   ├── pqc.go              # FIPS 204 ML-DSA-65, FIPS 203 ML-KEM-768, GCM2 AEAD
│   └── pqc_test.go         # Unit tests + Go testing.B benchmarks
├── x402/
│   ├── mandate.go          # Scoped AgentMandate, kill-switch, HTTP 402 handler, uNYX 70/20/10
│   └── mandate_test.go     # Over-cap, allowlist, kill-switch & httptest 402->200 verification
├── cmd/demo/main.go        # Single-command interactive walkthrough
├── cmd/server/main.go      # Local HTTP 402 -> ML-DSA-65 voucher -> HTTP 200 server
├── cmd/testnet/main.go     # Live public testnet verifier & optional bcp1... faucet client
├── docs/engineering-post.md
└── .github/workflows/ci.yml
```

---

## Live Public Testnet & Documentation

- **Architecture, 35s Live Demo & Benchmarks:** https://nyxsynth.com/architecture/
- **Engineering Deep Dive:** https://nyxsynth.com/blog/post-quantum-x402-settlement/
- **Live 4-Validator Block Explorer & Faucet:** https://explorer.nyxsynth.com/
- **Interactive x402 / PQ Wallet / WASM Playground:** https://platform.nyxsynth.com/
- **Security Policy:** [SECURITY.md](./SECURITY.md)

## Commercial & Enterprise Offerings (Asynchronous Scoping)

- **Post-Quantum HTTP 402 + MCP Production Starter Kit (€299 / $299):** [Instant Card / Global Checkout](https://buy.polar.sh/polar_cl_jh5mqk6HqmIYCwd2DfqGBrCRpMvOaqkBitUzS0eipAW)
- **48-Hour Post-Quantum & Crypto-Agility Risk Report (€490 / $490):** [Instant Card / Global Checkout](https://buy.polar.sh/polar_cl_GCD9sNKh1OXje2SL331ajMEGVLXrQiYlm7RQH1r6vHO)
- **Fixed-Scope Reviews & Sovereign PQC Programs:** [ofraMesseJ × NyxSynth Architecture Desk](https://platform.nyxsynth.com/oframessej)

## License

MIT — Copyright © 2026 NyxSynth (ofraMesseJ).
