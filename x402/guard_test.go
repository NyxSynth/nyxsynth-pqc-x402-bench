package x402

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/NyxSynth/nyxsynth-pqc-x402-bench/pqc"
)

func TestParseAndFormatNanounits(t *testing.T) {
	v, err := ParseAmountToNanounits("0.00025")
	if err != nil || v != 250_000 {
		t.Fatalf("expected 250000, got %d (err=%v)", v, err)
	}
	if got := FormatNanounits(v); got != "0.00025" {
		t.Fatalf("expected 0.00025, got %q", got)
	}
	if _, err := ParseAmountToNanounits("-1.00"); !errors.Is(err, ErrGuardInvalidAmount) {
		t.Fatalf("expected negative rejected, got %v", err)
	}
	if _, err := ParseAmountToNanounits("0.1234567891"); !errors.Is(err, ErrGuardInvalidAmount) {
		t.Fatalf("expected >9 decimals rejected, got %v", err)
	}
}

func TestRequirePaymentMiddlewareRawJSONAndSkip(t *testing.T) {
	master, err := pqc.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := pqc.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	ver := NewVerifier(100)
	if err := ver.FundAccount(master.Address, 10*UNYXPerNYX); err != nil {
		t.Fatal(err)
	}
	mandate, err := IssueMandate(master, agent, 5*UNYXPerNYX, 1*UNYXPerNYX, []string{"bcp1provider"}, 500)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/v1/infer", func(w http.ResponseWriter, r *http.Request) {
		v, ok := VoucherFromContext(r.Context())
		if !ok || v.MandateID != mandate.MandateID {
			t.Errorf("missing verified voucher in context")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	wrapped := RequirePayment(ver, MiddlewareConfig{
		Recipient: "bcp1provider",
		PriceUNYX: 250_000,
		Skip:      func(r *http.Request) bool { return r.URL.Path == "/healthz" },
	}, mux)

	// 1. Skipped /healthz passes without voucher
	recH := httptest.NewRecorder()
	wrapped.ServeHTTP(recH, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recH.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", recH.Code)
	}

	// 2. Unpaid /v1/infer returns 402 + WWW-Authenticate
	rec402 := httptest.NewRecorder()
	wrapped.ServeHTTP(rec402, httptest.NewRequest(http.MethodPost, "/v1/infer", nil))
	if rec402.Code != http.StatusPaymentRequired || rec402.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("expected 402 + WWW-Authenticate, got %d", rec402.Code)
	}

	// 3. Raw JSON voucher via X-NYX-Payment succeeds 200 OK
	voucher, err := SignVoucher(agent, mandate.MandateID, "bcp1provider", "/v1/infer", 250_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	rawVoucher, _ := json.Marshal(voucher)
	reqPaid := httptest.NewRequest(http.MethodPost, "/v1/infer", nil)
	reqPaid.Header.Set("X-NYX-Payment", string(rawVoucher))
	rec200 := httptest.NewRecorder()
	wrapped.ServeHTTP(rec200, reqPaid)
	if rec200.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on paid request, got %d (%s)", rec200.Code, rec200.Body.String())
	}
}

func TestSpendGuardRailAgnosticPersistenceKillSwitchAndRoundTripper(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "guard.json")
	guard, err := NewSpendGuard(SpendGuardConfig{
		Rail:       "usd",
		Currency:   "USD",
		MaxTotal:   "5.00",
		MaxPerCall: "2.00",
		Allowlist:  []string{"127.0.0.1"},
		StatePath:  stateFile,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Live HTTP server returning 200, 422, and 504
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("X-Request-Id", "req-go-1")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/bad":
			w.WriteHeader(http.StatusUnprocessableEntity)
		case "/timeout":
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: NewGuardedRoundTripper(guard, srv.Client().Transport, "1.00", nil),
	}

	// 200 OK confirms $1.00
	req1, _ := http.NewRequest(http.MethodPost, srv.URL+"/ok", nil)
	req1.Header.Set("Idempotency-Key", "go-k1")
	resp1, err := client.Do(req1)
	if err != nil || resp1.StatusCode != 200 {
		t.Fatalf("expected 200, got %v %v", resp1, err)
	}
	resp1.Body.Close()

	// 422 auto-releases
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/bad", nil)
	req2.Header.Set("Idempotency-Key", "go-k2")
	resp2, err := client.Do(req2)
	if err != nil || resp2.StatusCode != 422 {
		t.Fatalf("expected 422, got %v %v", resp2, err)
	}
	resp2.Body.Close()

	// 504 stays locked in pending (fail-closed)
	req3, _ := http.NewRequest(http.MethodPost, srv.URL+"/timeout", nil)
	req3.Header.Set("Idempotency-Key", "go-k3")
	resp3, err := client.Do(req3)
	if err != nil || resp3.StatusCode != 504 {
		t.Fatalf("expected 504, got %v %v", resp3, err)
	}
	resp3.Body.Close()

	// Trip kill switch while go-k3 is pending
	ks, err := guard.KillSwitch("runaway_loop", "ops")
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.PendingIdempotencyKey) != 1 || ks.PendingIdempotencyKey[0] != "go-k3" {
		t.Fatalf("expected go-k3 frozen in kill switch snapshot, got %+v", ks.PendingIdempotencyKey)
	}

	// Reconcile go-k3 as proven_not_settled -> appends reconciliation row, keeps snapshot immutable
	action, err := guard.Reconcile("go-k3", "proven_not_settled", "", "stripe_404")
	if err != nil || action != "safe_to_retry" {
		t.Fatalf("unexpected reconcile result: %s %v", action, err)
	}

	// Switch rail in 1 line & reload from disk to verify crash durability
	if err := guard.SwitchRail("nyx", "NYX"); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewSpendGuard(SpendGuardConfig{
		MaxTotal:   "5.00",
		MaxPerCall: "2.00",
		StatePath:  stateFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	st := reloaded.Status()
	if st["rail"] != "nyx" || st["revoked"] != true || st["spent"] != "1.00" || st["kill_switch_reconciliations"] != 1 {
		t.Fatalf("unexpected reloaded guard state: %+v", st)
	}
}
