# NyxSynth (`NYX`): Standalone Go 1.27 Post-Quantum (`FIPS 203/204`) & HTTP 402 Proof Harness

[![CI](https://github.com/NyxSynth/nyxsynth-pqc-x402-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/NyxSynth/nyxsynth-pqc-x402-bench/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/NyxSynth/nyxsynth-pqc-x402-bench.svg)](https://pkg.go.dev/github.com/NyxSynth/nyxsynth-pqc-x402-bench)
![Go 1.27 Zero Deps](https://img.shields.io/badge/Go_1.27-Zero_External_Deps-00ADD8?style=flat&logo=go&logoColor=white)
![ML-DSA-65 Verify](https://img.shields.io/badge/ML--DSA--65_Verify-0.248ms_%7C_0_allocs-29d398?style=flat)
[![Live Testnet Block](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fexplorer.nyxsynth.com%2Fapi%2Foverview&query=%24.state.height&label=Live_Testnet_Block&color=2d7dff)](https://explorer.nyxsynth.com/)
[![Agent Arena](https://img.shields.io/badge/Live_Sandbox-Agent_Arena-f0526c?style=flat)](https://platform.nyxsynth.com/arena)

A zero-dependency Go 1.27 standard-library proof, benchmark, and public audit repository for **[NyxSynth (`NYX`)](https://nyxsynth.com/)** (the Post-Quantum AI Currency: fixed `1,000,000,000 NYX` Mainnet cap, `0%` inflation, `9`-decimal pure `int64` `nNYX`, deterministic `70/20/10` fee split):

- **NIST FIPS 204 (`crypto/mldsa`):** Stateless constant-time `ML-DSA-65` keygen, signing (`3,309 B`), and zero-allocation verification (`1,952 B` public key).
- **NIST FIPS 203 (`crypto/mlkem`):** End-to-end `ML-KEM-768` key encapsulation round-trip (`1,184 B` ek / `1,088 B` ct / `32 B` shared secret).
- **Key-Committing AES-256-GCM (`GCM2`):** Domain-separated SHA3-256 key-commitment tag verified in constant time before AEAD decryption.
- **Scoped AI Agent Mandates (`AgentMandate`):** Offline master `ML-DSA-65` treasury key delegating hard per-TX caps, cumulative spend caps, recipient allowlists, expiry heights, and instant master-key kill-switch revocation.
- **1-Line `net/http` Server Middleware & Rail-Agnostic Client `SpendGuard` (`v0.4.0`):** Standard `x402.Middleware` / `x402.RequirePayment` (`net/http`, `chi`, `gorilla/mux`) plus `x402.SpendGuard` and `x402.NewGuardedRoundTripper` protecting real USD, EUR, USDC, Stripe, or OpenAI API spend today with crash-safe persistence, 3-state reconciliation, append-only kill-switch audit logs, and a 1-line `SwitchRail("nyx", "NYX")` upgrade path.
- **Frozen Cross-Language Test Vectors (`vectors/v1_cross_language_vectors.json`):** Immutable hex vectors for `NYX-MANDATE-ID-V2`, `NYX-X402-VOUCHER-V2`, `NYX-AGENT-MANDATE-REVOKE-V2`, 128-bit `70/20/10` fee conservation, and 9-decimal nanounit parsing verified identically in Go, Python, and TypeScript.
- **Native HTTP 402 (`x402`) Micro-Batching:** Real `net/http` `402 Payment Required` challenge/voucher handler plus net-delta voucher compression (`16,545 B` raw 5-voucher signatures to `3,405 B` net commit) with exact integer `70/20/10` fee conservation.
- **Public Audit Surface (`audit-surface/`):** Full production Go 1.27 PQC sidecar (`828 LOC`, `CGO_ENABLED=0`) and TLA+ 2-phase BFT formal safety specification (`175 LOC`, `12,192` states verified).

> **Status Note:** This MIT repository isolates the verifiable post-quantum cryptography, HTTP 402 mandate/settlement logic, and core audit surface using pure Go 1.27 stdlib (zero external packages in `go.mod`). Our live 4-validator cluster currently operates in **Public Testnet** mode (`2.55M+` blocks, zero monetary value); value-bearing Mainnet remains gated by `MainnetLaunchGate` until independent external audits and multi-operator soak tests pass.

---

## 1-Line Go `net/http` Middleware & Rail-Agnostic `SpendGuard` (`v0.4.0`)

```go
// 1. Server side: drop-in net/http / chi / gorilla/mux HTTP 402 paywall
mux.Handle("/v1/inference", x402.RequirePayment(ver, x402.MiddlewareConfig{
    Recipient: computeAgentAddr,
    PriceUNYX: 5_000,
}, aiHandler))

// 2. Client side: protect real USD/USDC/OpenAI/Stripe API calls today, flip to NYX later
guard, _ := x402.NewSpendGuard(x402.SpendGuardConfig{
    Rail: "usd", Currency: "USD", MaxTotal: "25.00", MaxPerCall: "2.00",
    Allowlist: []string{"api.openai.com"}, StatePath: "guard.json",
})
client := &http.Client{Transport: x402.NewGuardedRoundTripper(guard, nil, "0.50", nil)}
```

---

## Quick Start (Requires Go 1.27+)

```bash
git clone https://github.com/NyxSynth/nyxsynth-pqc-x402-bench.git
cd nyxsynth-pqc-x402-bench

# 1. Verify unit tests, HTTP 402 handler, guardrail breaches & kill-switch revocation
go test -v -race ./...

# 2. Run the end-to-end CLI walkthrough
go run ./cmd/demo

# 3. Start a live local HTTP 402 -> ML-DSA-65 voucher -> HTTP 200 server
go run ./cmd/server

# 4. Verify the live 4-validator public testnet (add -faucet to generate a PQ wallet & drip 25 testnet NYX)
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

*(In our production Python 3.12 stdlib + Go 1.27 persistent IPC sidecar architecture, adding local pipe framing yields `0.371 ms` p50 for `ML-DSA-65 Verify` and `0.612 ms` p50 for `ML-KEM-768 Round-Trip`.)*

---

## Repository Layout

```text
.
├── go.mod                  # go 1.27 (zero third-party require lines)
├── audit-surface/          # Production Go 1.27 PQC sidecar (828 LOC) + TLA+ BFT spec (175 LOC)
├── pqc/
│   ├── pqc.go              # FIPS 204 ML-DSA-65, FIPS 203 ML-KEM-768, GCM2 AEAD
│   └── pqc_test.go         # Unit tests + Go testing.B benchmarks
├── x402/
│   ├── mandate.go          # Scoped AgentMandate, kill-switch, HTTP 402 handler, 70/20/10 split
│   ├── mandate_test.go     # Over-cap, allowlist, kill-switch & httptest 402->200 verification
│   ├── guard.go            # 1-line net/http Middleware, rail-agnostic SpendGuard & GuardedRoundTripper
│   ├── guard_test.go       # Live httptest 200/422/504, crash persistence & kill-switch tests
│   └── vectors_test.go     # Frozen cross-language hex vector verifier
├── vectors/
│   └── v1_cross_language_vectors.json # Versioned immutable hex vectors (Go/Python/TypeScript)
├── cmd/demo/main.go        # Single-command interactive walkthrough
├── cmd/server/main.go      # Local HTTP 402 -> ML-DSA-65 voucher -> HTTP 200 server
├── cmd/testnet/main.go     # Live public testnet verifier & optional bcp1... faucet client
├── docs/engineering-post.md
└── .github/workflows/ci.yml
```

---

## Live Public Testnet & Companion Repos (Zero Signup)

- **Live 4-Validator Explorer & Monetary Policy JSON:** https://explorer.nyxsynth.com/ · https://explorer.nyxsynth.com/api/monetary-policy
- **3-Line Python HTTP 402 SDK, 10s Live Demo & MCP Server:** https://github.com/NyxSynth/nyxsynth-mcp
- **Testnet-v2 External Validator Kit (Docker Compose):** https://github.com/NyxSynth/testnet-validators
- **Agent Arena (Break a Live Spend Cap & Kill-Switch):** https://platform.nyxsynth.com/arena
- **NyxGuard (Free 1-Tap 2027 PQC Edge Scanner):** https://platform.nyxsynth.com/nyxguard
- **Architecture & 35s Walkthrough:** https://nyxsynth.com/architecture/
- **Security Policy:** [SECURITY.md](./SECURITY.md)

## License

MIT. Copyright (c) 2026 NyxSynth (ofraMesseJ).

## Machine-Readable Context
- `llms.txt`: https://platform.nyxsynth.com/llms.txt
- Python SDK & MCP Server (PyPI, zero dependencies): `pip install nyxsynth-mcp` (https://pypi.org/project/nyxsynth-mcp/)

## Python HTTP 402 SDK & Machine Discovery

- **Python SDK + MCP Server (`v0.4.0` on PyPI, zero external dependencies, thread-safe SQLite WAL, FastAPI / LangGraph / CrewAI adapters):** `pip install nyxsynth-mcp && nyxsynth-mcp --demo`
- **Interactive Browser Sandbox (SQLite WAL Crash Recovery + Red-Team):** `https://platform.nyxsynth.com/arena`
- **x402 Discovery Manifest:** `https://platform.nyxsynth.com/.well-known/x402`
- **Google A2A Agent Card:** `https://platform.nyxsynth.com/.well-known/agent-card.json`
- **LLM Context:** `https://platform.nyxsynth.com/llms.txt`
