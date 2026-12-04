package x402

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NyxSynth/nyxsynth-pqc-x402-bench/pqc"
)

func TestMandateBatchGuardrailsAndKillSwitch(t *testing.T) {
	master, err := pqc.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := pqc.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}

	ver := NewVerifier(100_000)
	mandate, err := IssueMandate(
		master,
		agent,
		50*UNYXPerNYX, // 50 NYX total cap
		5*UNYXPerNYX,  // 5 NYX per-TX cap
		[]string{"provider-abyssal-compute-01", "mcp-x402-wasm-prover"},
		105_000,
	)
	if err != nil {
		t.Fatalf("IssueMandate failed: %v", err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		t.Fatalf("RegisterMandate failed: %v", err)
	}

	// 1. Valid 5x HTTP 402 voucher burst compressed into a single net-delta commit
	batch := make([]*Voucher, 5)
	for i := range batch {
		v, err := SignVoucher(agent, mandate.MandateID, "provider-abyssal-compute-01", "/v1/inference", 210_000, uint64(i+1))
		if err != nil {
			t.Fatalf("SignVoucher %d failed: %v", i, err)
		}
		batch[i] = v
	}
	split, err := ver.SettleMicroBatch(batch)
	if err != nil {
		t.Fatalf("SettleMicroBatch failed: %v", err)
	}
	if split.GrossUNYX != 1_050_000 {
		t.Fatalf("gross = %d, want 1050000", split.GrossUNYX)
	}
	sum := split.ProviderUNYX + split.ValidatorUNYX + split.BurnUNYX + split.TreasuryUNYX
	if sum != split.GrossUNYX {
		t.Fatalf("uNYX conservation violated: %d != %d", sum, split.GrossUNYX)
	}

	// 2. Over-cap breach (> 5 NYX per TX) must be rejected
	overCap, err := SignVoucher(agent, mandate.MandateID, "provider-abyssal-compute-01", "/v1/inference", 6*UNYXPerNYX, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.VerifyVoucher(overCap); !errors.Is(err, ErrPerTXCapExceeded) {
		t.Fatalf("expected ErrPerTXCapExceeded, got %v", err)
	}

	// 3. Prompt-injected unauthorized recipient must be rejected
	hijack, err := SignVoucher(agent, mandate.MandateID, "attacker-drain-wallet", "/v1/inference", 100_000, 101)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.VerifyVoucher(hijack); !errors.Is(err, ErrRecipientBlocked) {
		t.Fatalf("expected ErrRecipientBlocked, got %v", err)
	}

	// 4. Master-key kill-switch immediately blocks subsequent otherwise-valid vouchers
	rev, err := SignRevocation(master, mandate.MandateID, "emergency_kill_switch_test")
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.ApplyRevocation(rev); err != nil {
		t.Fatalf("ApplyRevocation failed: %v", err)
	}
	afterRevoke, err := SignVoucher(agent, mandate.MandateID, "provider-abyssal-compute-01", "/v1/inference", 100_000, 102)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.VerifyVoucher(afterRevoke); !errors.Is(err, ErrMandateRevoked) {
		t.Fatalf("expected ErrMandateRevoked, got %v", err)
	}
}

func TestHTTP402ChallengeAndSettlement(t *testing.T) {
	master, _ := pqc.GenerateMLDSA65()
	agent, _ := pqc.GenerateMLDSA65()
	ver := NewVerifier(100_000)
	mandate, _ := IssueMandate(master, agent, 10*UNYXPerNYX, 2*UNYXPerNYX, []string{"mcp-x402-wasm-prover"}, 101_000)
	if err := ver.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}

	handler := NewHTTP402Handler(ver, "mcp-x402-wasm-prover", "/v1/prove", 50_000, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"oracle":"float-free-wasm-1.0"}`))
	}))

	// Unpaid request must return HTTP 402 Payment Required
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/v1/prove", nil))
	if rec1.Code != http.StatusPaymentRequired {
		t.Fatalf("unpaid status = %d, want 402", rec1.Code)
	}
	if rec1.Header().Get("X-Payment-Scheme") != "FIPS-204-ML-DSA-65" {
		t.Fatalf("missing X-Payment-Scheme header")
	}

	// Paid request carrying ML-DSA-65 voucher unlocks HTTP 200 OK
	v, err := SignVoucher(agent, mandate.MandateID, "mcp-x402-wasm-prover", "/v1/prove", 50_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(v)
	req2 := httptest.NewRequest(http.MethodPost, "/v1/prove", nil)
	req2.Header.Set("X-Payment-Voucher", base64.StdEncoding.EncodeToString(raw))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("paid status = %d, want 200 (body=%s)", rec2.Code, rec2.Body.String())
	}
}

func TestTwoVerifierSettlementVsRevocation(t *testing.T) {
	master, err := pqc.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := pqc.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	mandate, err := IssueMandate(master, agent, 10*UNYXPerNYX, 5*UNYXPerNYX, []string{"mcp-x402-wasm-prover"}, 200_000)
	if err != nil {
		t.Fatal(err)
	}

	merchantVer := NewVerifier(100_000)
	chainVer := NewVerifier(100_000)
	if err := merchantVer.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}
	if err := chainVer.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}

	// Run A: active mandate — merchant verifies off-chain, chain settles once; replay fails.
	v1, err := SignVoucher(agent, mandate.MandateID, "mcp-x402-wasm-prover", "/v1/prove", 50_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := merchantVer.VerifyVoucher(v1); err != nil {
		t.Fatalf("merchantVer.VerifyVoucher(v1) = %v, want nil", err)
	}
	split, err := chainVer.SettleMicroBatch([]*Voucher{v1})
	if err != nil {
		t.Fatalf("chainVer.SettleMicroBatch(v1) = %v, want nil", err)
	}
	if split.GrossUNYX != 50_000 {
		t.Fatalf("GrossUNYX = %d, want 50000", split.GrossUNYX)
	}
	if _, err := chainVer.SettleMicroBatch([]*Voucher{v1}); err != ErrNonceReplayed {
		t.Fatalf("duplicate settle err = %v, want ErrNonceReplayed", err)
	}

	// Run B: revoked before settlement — merchant verifies optimistically, chain revokes, settlement returns ErrMandateRevoked.
	v2, err := SignVoucher(agent, mandate.MandateID, "mcp-x402-wasm-prover", "/v1/prove", 50_000, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := merchantVer.VerifyVoucher(v2); err != nil {
		t.Fatalf("merchantVer.VerifyVoucher(v2) = %v, want nil", err)
	}
	rev, err := SignRevocation(master, mandate.MandateID, "test_revocation")
	if err != nil {
		t.Fatal(err)
	}
	if err := chainVer.ApplyRevocation(rev); err != nil {
		t.Fatalf("chainVer.ApplyRevocation = %v, want nil", err)
	}
	if _, err := chainVer.SettleMicroBatch([]*Voucher{v2}); err != ErrMandateRevoked {
		t.Fatalf("revoked settle err = %v, want ErrMandateRevoked", err)
	}
}

func TestSettleMicroBatchAtomicOnError(t *testing.T) {
	master, err := pqc.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := pqc.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	ver := NewVerifier(100_000)
	mandate, err := IssueMandate(master, agent, 100_000, 80_000, []string{"mcp-x402-wasm-prover"}, 200_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}

	// Batch [v1(60k), v2(60k)] exceeds MaxTotalUNYX(100k) on v2; v1's nonce and spend must NOT be committed.
	v1, err := SignVoucher(agent, mandate.MandateID, "mcp-x402-wasm-prover", "/v1/prove", 60_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := SignVoucher(agent, mandate.MandateID, "mcp-x402-wasm-prover", "/v1/prove", 60_000, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ver.SettleMicroBatch([]*Voucher{v1, v2}); err != ErrTotalCapExceeded {
		t.Fatalf("oversized batch err = %v, want ErrTotalCapExceeded", err)
	}

	// Re-submitting v1 alone must succeed (proving nonce 1 and 60k spend were not mutated on failure).
	split, err := ver.SettleMicroBatch([]*Voucher{v1})
	if err != nil {
		t.Fatalf("v1 alone after rejected batch = %v, want nil", err)
	}
	if split.GrossUNYX != 60_000 {
		t.Fatalf("GrossUNYX = %d, want 60000", split.GrossUNYX)
	}
}

func BenchmarkX402VerifyVoucher(b *testing.B) {
	master, err := pqc.GenerateMLDSA65()
	if err != nil {
		b.Fatal(err)
	}
	agent, err := pqc.GenerateMLDSA65()
	if err != nil {
		b.Fatal(err)
	}
	ver := NewVerifier(100_000)
	mandate, err := IssueMandate(master, agent, 1_000_000*UNYXPerNYX, 5*UNYXPerNYX, []string{"mcp-x402-wasm-prover"}, 200_000)
	if err != nil {
		b.Fatal(err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		b.Fatal(err)
	}
	// Pre-sign vouchers to benchmark pure verification + guardrail enforcement
	const poolSize = 256
	pool := make([]*Voucher, poolSize)
	for i := range pool {
		v, err := SignVoucher(agent, mandate.MandateID, "mcp-x402-wasm-prover", "/v1/prove", 10_000, uint64(i+1))
		if err != nil {
			b.Fatal(err)
		}
		pool[i] = v
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		v := pool[i%poolSize]
		if err := pqc.VerifyMLDSA65(agent.Public.Bytes(), v.signingBytes(), mustB64(b, v.AgentSig)); err != nil {
			b.Fatal(err)
		}
	}
}

func mustB64(b *testing.B, s string) []byte {
	b.Helper()
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b.Fatal(err)
	}
	return out
}
