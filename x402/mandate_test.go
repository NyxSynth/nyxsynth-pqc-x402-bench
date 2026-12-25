package x402

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NyxSynth/nyxsynth-pqc-x402-bench/pqc"
)

func mustFund(t *testing.T, ver *Verifier, addr string, amt int64) {
	t.Helper()
	if err := ver.FundAccount(addr, amt); err != nil {
		t.Fatalf("FundAccount(%s, %d): %v", addr, amt, err)
	}
}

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
	mustFund(t, ver, master.Address, 100*UNYXPerNYX)
	mandate, err := IssueMandate(
		master,
		agent,
		50*UNYXPerNYX,
		5*UNYXPerNYX,
		[]string{"provider-abyssal-compute-01", "mcp-x402-wasm-prover"},
		105_000,
	)
	if err != nil {
		t.Fatalf("IssueMandate failed: %v", err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		t.Fatalf("RegisterMandate failed: %v", err)
	}
	if got := ver.BalanceOf(master.Address); got != 50*UNYXPerNYX {
		t.Fatalf("remaining available balance = %d, want 50 NYX", got)
	}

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

	overCap, err := SignVoucher(agent, mandate.MandateID, "provider-abyssal-compute-01", "/v1/inference", 6*UNYXPerNYX, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.VerifyVoucher(overCap); !errors.Is(err, ErrPerTXCapExceeded) {
		t.Fatalf("expected ErrPerTXCapExceeded, got %v", err)
	}

	hijack, err := SignVoucher(agent, mandate.MandateID, "attacker-drain-wallet", "/v1/inference", 100_000, 101)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.VerifyVoucher(hijack); !errors.Is(err, ErrRecipientBlocked) {
		t.Fatalf("expected ErrRecipientBlocked, got %v", err)
	}

	rev, err := SignRevocation(master, mandate.MandateID, "emergency_kill_switch_test")
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.ApplyRevocation(rev); err != nil {
		t.Fatalf("ApplyRevocation failed: %v", err)
	}
	if got, want := ver.BalanceOf(master.Address), 100*UNYXPerNYX-1_050_000; got != want {
		t.Fatalf("post-revoke balance = %d, want %d", got, want)
	}
	afterRevoke, err := SignVoucher(agent, mandate.MandateID, "provider-abyssal-compute-01", "/v1/inference", 100_000, 102)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.VerifyVoucher(afterRevoke); !errors.Is(err, ErrMandateRevoked) {
		t.Fatalf("expected ErrMandateRevoked, got %v", err)
	}
}

func TestHTTP402ChallengeAndSameVerifierSettlement(t *testing.T) {
	master, _ := pqc.GenerateMLDSA65()
	agent, _ := pqc.GenerateMLDSA65()
	ver := NewVerifier(100_000)
	mustFund(t, ver, master.Address, 10*UNYXPerNYX)
	mandate, _ := IssueMandate(master, agent, 10*UNYXPerNYX, 2*UNYXPerNYX, []string{"mcp-x402-wasm-prover"}, 101_000)
	if err := ver.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}

	var ctxVoucher *Voucher
	handler := NewHTTP402Handler(ver, "mcp-x402-wasm-prover", "/v1/prove", 50_000, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v, ok := VoucherFromContext(r.Context()); ok {
			ctxVoucher = v
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"oracle":"float-free-wasm-1.0"}`))
	}))

	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/v1/prove", nil))
	if rec1.Code != http.StatusPaymentRequired {
		t.Fatalf("unpaid status = %d, want 402", rec1.Code)
	}
	if rec1.Header().Get("X-Payment-Scheme") != "FIPS-204-ML-DSA-65" {
		t.Fatalf("missing X-Payment-Scheme header")
	}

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
	if ctxVoucher == nil || ctxVoucher.Nonce != 1 {
		t.Fatalf("expected accepted voucher in request context, got %+v", ctxVoucher)
	}

	req3 := httptest.NewRequest(http.MethodPost, "/v1/prove", nil)
	req3.Header.Set("X-Payment-Voucher", base64.StdEncoding.EncodeToString(raw))
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("replay status = %d, want 403", rec3.Code)
	}

	if pending := ver.PendingVouchers("mcp-x402-wasm-prover"); len(pending) != 1 {
		t.Fatalf("pending count = %d, want 1", len(pending))
	}
	split, err := ver.SettlePending("mcp-x402-wasm-prover")
	if err != nil {
		t.Fatalf("SettlePending on same verifier failed: %v", err)
	}
	if split.GrossUNYX != 50_000 || split.VoucherCount != 1 {
		t.Fatalf("unexpected split: %+v", split)
	}
	if _, err := ver.SettlePending("mcp-x402-wasm-prover"); !errors.Is(err, ErrNoPendingVouchers) {
		t.Fatalf("second SettlePending = %v, want ErrNoPendingVouchers", err)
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
	mustFund(t, merchantVer, master.Address, 10*UNYXPerNYX)
	mustFund(t, chainVer, master.Address, 10*UNYXPerNYX)
	if err := merchantVer.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}
	if err := chainVer.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}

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
	mustFund(t, ver, master.Address, 100_000)
	mandate, err := IssueMandate(master, agent, 100_000, 80_000, []string{"mcp-x402-wasm-prover"}, 200_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}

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

	split, err := ver.SettleMicroBatch([]*Voucher{v1})
	if err != nil {
		t.Fatalf("v1 alone after rejected batch = %v, want nil", err)
	}
	if split.GrossUNYX != 60_000 {
		t.Fatalf("GrossUNYX = %d, want 60000", split.GrossUNYX)
	}
}

func TestSecurity_ReRegisterMandateBlocked(t *testing.T) {
	master, _ := pqc.GenerateMLDSA65()
	agent, _ := pqc.GenerateMLDSA65()
	ver := NewVerifier(100_000)
	mustFund(t, ver, master.Address, 20*UNYXPerNYX)

	m, err := IssueMandate(master, agent, 10*UNYXPerNYX, 5*UNYXPerNYX, []string{"svc"}, 200_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.RegisterMandate(m); err != nil {
		t.Fatal(err)
	}
	v1, _ := SignVoucher(agent, m.MandateID, "svc", "/a", 1*UNYXPerNYX, 1)
	if err := ver.VerifyVoucher(v1); err != nil {
		t.Fatal(err)
	}
	rev, _ := SignRevocation(master, m.MandateID, "compromised")
	if err := ver.ApplyRevocation(rev); err != nil {
		t.Fatal(err)
	}

	if err := ver.RegisterMandate(m); !errors.Is(err, ErrMandateAlreadyRegistered) {
		t.Fatalf("re-register err = %v, want ErrMandateAlreadyRegistered", err)
	}
	if err := ver.VerifyVoucher(v1); !errors.Is(err, ErrMandateRevoked) {
		t.Fatalf("post-reregister voucher err = %v, want ErrMandateRevoked", err)
	}
}

func TestSecurity_MandateIDBoundToMasterKey(t *testing.T) {
	victimMaster, _ := pqc.GenerateMLDSA65()
	attackerMaster, _ := pqc.GenerateMLDSA65()
	agent, _ := pqc.GenerateMLDSA65()
	ver := NewVerifier(100_000)
	mustFund(t, ver, victimMaster.Address, 10*UNYXPerNYX)
	mustFund(t, ver, attackerMaster.Address, 10*UNYXPerNYX)

	victimMandate, _ := IssueMandate(victimMaster, agent, 10*UNYXPerNYX, 5*UNYXPerNYX, []string{"svc"}, 200_000)
	if err := ver.RegisterMandate(victimMandate); err != nil {
		t.Fatal(err)
	}

	forged := &AgentMandate{
		MandateID:         victimMandate.MandateID,
		MasterAddress:     attackerMaster.Address,
		MasterPubKeyB64:   base64.StdEncoding.EncodeToString(attackerMaster.Public.Bytes()),
		AgentAddress:      agent.Address,
		AgentPubKeyB64:    base64.StdEncoding.EncodeToString(agent.Public.Bytes()),
		MaxTotalUNYX:      10 * UNYXPerNYX,
		MaxPerTXUNYX:      5 * UNYXPerNYX,
		AllowedRecipients: []string{"svc"},
		ExpiryBlock:       200_000,
	}
	sig, err := pqc.SignMLDSA65(attackerMaster.Private, forged.signingBytes())
	if err != nil {
		t.Fatal(err)
	}
	forged.MasterSigB64 = base64.StdEncoding.EncodeToString(sig)

	if err := ver.RegisterMandate(forged); !errors.Is(err, ErrMandateIDMismatch) {
		t.Fatalf("forged MandateID err = %v, want ErrMandateIDMismatch", err)
	}

	rev, _ := SignRevocation(victimMaster, victimMandate.MandateID, "still_owned_by_victim")
	if err := ver.ApplyRevocation(rev); err != nil {
		t.Fatalf("victim ApplyRevocation failed: %v", err)
	}
}

func TestSecurity_Int64CapAndFeeOverflowProtection(t *testing.T) {
	master, _ := pqc.GenerateMLDSA65()
	agent, _ := pqc.GenerateMLDSA65()
	ver := NewVerifier(100_000)
	maxCap := int64(math.MaxInt64 - 100)
	mustFund(t, ver, master.Address, maxCap)

	m, err := IssueMandate(master, agent, maxCap, maxCap, []string{"svc"}, 200_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.RegisterMandate(m); err != nil {
		t.Fatal(err)
	}

	hugeAmt := maxCap - 500
	v1, err := SignVoucher(agent, m.MandateID, "svc", "/huge", hugeAmt, 1)
	if err != nil {
		t.Fatal(err)
	}
	split, err := ver.SettleMicroBatch([]*Voucher{v1})
	if err != nil {
		t.Fatalf("SettleMicroBatch(hugeAmt) failed: %v", err)
	}
	if split.ProviderUNYX <= 0 || split.ValidatorUNYX <= 0 || split.BurnUNYX <= 0 || split.TreasuryUNYX <= 0 {
		t.Fatalf("negative or zero split component detected on huge amount: %+v", split)
	}
	if got := split.ProviderUNYX + split.ValidatorUNYX + split.BurnUNYX + split.TreasuryUNYX; got != split.GrossUNYX {
		t.Fatalf("conservation failed on huge amount: %d != %d", got, split.GrossUNYX)
	}

	v2, err := SignVoucher(agent, m.MandateID, "svc", "/overflow", 1_000, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.VerifyVoucher(v2); !errors.Is(err, ErrTotalCapExceeded) {
		t.Fatalf("overflow cap check err = %v, want ErrTotalCapExceeded", err)
	}
	if _, err := ver.SettleMicroBatch([]*Voucher{v2}); !errors.Is(err, ErrTotalCapExceeded) {
		t.Fatalf("overflow batch cap check err = %v, want ErrTotalCapExceeded", err)
	}
}

func TestSecurity_LengthPrefixedCanonicalSigningPreventsDelimiterCollisions(t *testing.T) {
	master, _ := pqc.GenerateMLDSA65()
	agent, _ := pqc.GenerateMLDSA65()

	va, err := SignVoucher(agent, "m1", "a|b", "c", 100, 1)
	if err != nil {
		t.Fatal(err)
	}
	vb, err := SignVoucher(agent, "m1", "a", "b|c", 100, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(va.signingBytes(), vb.signingBytes()) {
		t.Fatal("voucher signing bytes collided across pipe delimiter boundary")
	}
	if err := pqc.VerifyMLDSA65(agent.Public.Bytes(), vb.signingBytes(), mustDecodeB64(t, va.AgentSig)); err == nil {
		t.Fatal("voucher signature unexpectedly verified across delimiter-shifted fields")
	}

	m1, err := IssueMandate(master, agent, 1000, 500, []string{"a,b"}, 200_000)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := IssueMandate(master, agent, 1000, 500, []string{"a", "b"}, 200_000)
	if err != nil {
		t.Fatal(err)
	}
	if m1.MandateID == m2.MandateID || bytes.Equal(m1.signingBytes(), m2.signingBytes()) {
		t.Fatal("mandate ID or signing bytes collided across comma allowlist boundary")
	}
}

func TestSecurity_BlockHeightSetterAndMandateExpiry(t *testing.T) {
	master, _ := pqc.GenerateMLDSA65()
	agent, _ := pqc.GenerateMLDSA65()
	ver := NewVerifier(100_000)
	mustFund(t, ver, master.Address, 10*UNYXPerNYX)

	m, err := IssueMandate(master, agent, 10*UNYXPerNYX, 5*UNYXPerNYX, []string{"svc"}, 100_010)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.RegisterMandate(m); err != nil {
		t.Fatal(err)
	}

	if err := ver.SetBlockHeight(99_999); !errors.Is(err, ErrBlockHeightRegression) {
		t.Fatalf("regression err = %v, want ErrBlockHeightRegression", err)
	}
	if err := ver.SetBlockHeight(100_011); err != nil {
		t.Fatal(err)
	}
	if ver.CurrentBlock() != 100_011 {
		t.Fatalf("CurrentBlock() = %d, want 100011", ver.CurrentBlock())
	}
	v, _ := SignVoucher(agent, m.MandateID, "svc", "/x", 1000, 1)
	if err := ver.VerifyVoucher(v); !errors.Is(err, ErrMandateExpired) {
		t.Fatalf("expired voucher err = %v, want ErrMandateExpired", err)
	}
	refund, err := ver.ReclaimExpiredMandate(m.MandateID)
	if err != nil || refund != 10*UNYXPerNYX {
		t.Fatalf("ReclaimExpiredMandate = (%d, %v), want (%d, nil)", refund, err, 10*UNYXPerNYX)
	}
}

func TestSecurity_MandateFundingRequired(t *testing.T) {
	master, _ := pqc.GenerateMLDSA65()
	agent, _ := pqc.GenerateMLDSA65()
	ver := NewVerifier(100_000)

	m, err := IssueMandate(master, agent, 10*UNYXPerNYX, 5*UNYXPerNYX, []string{"svc"}, 200_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.RegisterMandate(m); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("unfunded RegisterMandate = %v, want ErrInsufficientFunds", err)
	}
	mustFund(t, ver, master.Address, 9*UNYXPerNYX)
	if err := ver.RegisterMandate(m); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("underfunded RegisterMandate = %v, want ErrInsufficientFunds", err)
	}
	mustFund(t, ver, master.Address, 1*UNYXPerNYX)
	if err := ver.RegisterMandate(m); err != nil {
		t.Fatalf("funded RegisterMandate failed: %v", err)
	}
	m2, _ := IssueMandate(master, agent, 1*UNYXPerNYX, 1*UNYXPerNYX, []string{"svc"}, 200_001)
	if err := ver.RegisterMandate(m2); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("second unfunded mandate = %v, want ErrInsufficientFunds", err)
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
	if err := ver.FundAccount(master.Address, 1_000_000*UNYXPerNYX); err != nil {
		b.Fatal(err)
	}
	mandate, err := IssueMandate(master, agent, 1_000_000*UNYXPerNYX, 5*UNYXPerNYX, []string{"mcp-x402-wasm-prover"}, 200_000)
	if err != nil {
		b.Fatal(err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		b.Fatal(err)
	}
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

func mustDecodeB64(t *testing.T, s string) []byte {
	t.Helper()
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
