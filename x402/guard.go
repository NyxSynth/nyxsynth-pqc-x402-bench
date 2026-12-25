package x402

import (
	"context"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// NanounitsPerUnit defines exact 9-decimal integer accounting (1 unit = 1,000,000,000 nanounits).
	NanounitsPerUnit int64 = 1_000_000_000
)

var (
	ErrGuardRevoked        = errors.New("x402: spend guard permanently revoked by kill switch")
	ErrGuardTargetBlocked  = errors.New("x402: target host not in spend guard allowlist")
	ErrGuardPerCallCap     = errors.New("x402: amount exceeds per-call spend cap")
	ErrGuardBudgetExhaust  = errors.New("x402: cumulative spend exceeds total cap")
	ErrGuardAlreadySettled = errors.New("x402: idempotency key already confirmed")
	ErrGuardPendingLocked  = errors.New("x402: ambiguous pending reservation locked until reconciled")
	ErrGuardUnknownKey     = errors.New("x402: unknown idempotency key")
	ErrGuardInvalidAmount  = errors.New("x402: invalid decimal amount")
	ErrGuardInvalidConfig  = errors.New("x402: invalid spend guard configuration")
	ErrGuardInvalidOutcome = errors.New("x402: expected outcome settled, proven_not_settled, or could_not_check")
)

// ParseAmountToNanounits parses a non-negative decimal string (up to 9 fractional digits)
// into exact int64 nanounits with zero floating-point conversion.
func ParseAmountToNanounits(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return 0, ErrGuardInvalidAmount
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, ErrGuardInvalidAmount
	}
	wholeStr := parts[0]
	fracStr := ""
	if len(parts) == 2 {
		fracStr = parts[1]
	}
	if wholeStr == "" && fracStr == "" {
		return 0, ErrGuardInvalidAmount
	}
	if len(fracStr) > 9 {
		return 0, ErrGuardInvalidAmount
	}
	for _, r := range wholeStr {
		if r < '0' || r > '9' {
			return 0, ErrGuardInvalidAmount
		}
	}
	for _, r := range fracStr {
		if r < '0' || r > '9' {
			return 0, ErrGuardInvalidAmount
		}
	}
	var whole int64
	if wholeStr != "" {
		w, err := strconv.ParseInt(wholeStr, 10, 64)
		if err != nil || w < 0 {
			return 0, ErrGuardInvalidAmount
		}
		if w > math.MaxInt64/NanounitsPerUnit {
			return 0, ErrAmountOverflow
		}
		whole = w * NanounitsPerUnit
	}
	var frac int64
	if fracStr != "" {
		padded := fracStr + strings.Repeat("0", 9-len(fracStr))
		f, err := strconv.ParseInt(padded, 10, 64)
		if err != nil || f < 0 {
			return 0, ErrGuardInvalidAmount
		}
		frac = f
	}
	if frac > math.MaxInt64-whole {
		return 0, ErrAmountOverflow
	}
	return whole + frac, nil
}

// FormatNanounits formats exact integer nanounits as a normalized decimal string.
func FormatNanounits(nano int64) string {
	neg := nano < 0
	var mag uint64
	if neg {
		mag = uint64(-(nano + 1)) + 1
	} else {
		mag = uint64(nano)
	}
	whole := mag / uint64(NanounitsPerUnit)
	frac := mag % uint64(NanounitsPerUnit)
	var out string
	if frac == 0 {
		out = fmt.Sprintf("%d.00", whole)
	} else {
		fs := strings.TrimRight(fmt.Sprintf("%09d", frac), "0")
		if len(fs) == 1 {
			fs += "0"
		}
		out = fmt.Sprintf("%d.%s", whole, fs)
	}
	if neg {
		return "-" + out
	}
	return out
}

// MiddlewareConfig configures the 1-line standard net/http HTTP 402 server middleware.
type MiddlewareConfig struct {
	Recipient string
	// Resource overrides r.URL.Path when non-empty.
	Resource  string
	PriceUNYX int64
	// Skip optionally bypasses HTTP 402 enforcement (e.g. for /healthz).
	Skip func(r *http.Request) bool
}

// Middleware returns a standard net/http middleware (`func(http.Handler) http.Handler`)
// compatible with net/http.ServeMux, chi, and gorilla/mux. Accepts vouchers via
// X-Payment-Voucher, X-NYX-Payment, or PAYMENT-SIGNATURE (base64 or raw JSON).
func Middleware(ver *Verifier, cfg MiddlewareConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg.Skip != nil && cfg.Skip(r) {
				next.ServeHTTP(w, r)
				return
			}
			resource := cfg.Resource
			if resource == "" {
				resource = r.URL.Path
				if resource == "" {
					resource = "/"
				}
			}
			rawHeader := strings.TrimSpace(r.Header.Get("X-Payment-Voucher"))
			if rawHeader == "" {
				rawHeader = strings.TrimSpace(r.Header.Get("X-NYX-Payment"))
			}
			if rawHeader == "" {
				rawHeader = strings.TrimSpace(r.Header.Get("PAYMENT-SIGNATURE"))
			}
			if rawHeader == "" {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`NYX402 recipient="%s", resource="%s"`, cfg.Recipient, resource))
				w.Header().Set("X-Payment-Protocol", "nyxsynth-x402-v2")
				w.Header().Set("X-Payment-Scheme", "FIPS-204-ML-DSA-65")
				w.Header().Set("X-Payment-Recipient", cfg.Recipient)
				w.Header().Set("X-Payment-Amount-uNYX", strconv.FormatInt(cfg.PriceUNYX, 10))
				w.WriteHeader(http.StatusPaymentRequired)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":       "payment_required",
					"protocol":    "nyxsynth-x402-v2",
					"scheme":      "ML-DSA-65",
					"recipient":   cfg.Recipient,
					"resource":    resource,
					"amount_unyx": cfg.PriceUNYX,
				})
				return
			}

			var payloadBytes []byte
			if strings.HasPrefix(rawHeader, "{") {
				payloadBytes = []byte(rawHeader)
			} else {
				decoded, err := base64.StdEncoding.DecodeString(rawHeader)
				if err != nil {
					http.Error(w, "malformed payment voucher header", http.StatusBadRequest)
					return
				}
				payloadBytes = decoded
			}
			var v Voucher
			if err := json.Unmarshal(payloadBytes, &v); err != nil {
				http.Error(w, "invalid voucher JSON", http.StatusBadRequest)
				return
			}
			if v.Recipient != cfg.Recipient || v.Resource != resource || v.AmountUNYX < cfg.PriceUNYX {
				http.Error(w, "voucher does not satisfy HTTP 402 price/recipient challenge", http.StatusPaymentRequired)
				return
			}
			if err := ver.VerifyVoucher(&v); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			cp := v
			ctx := context.WithValue(r.Context(), voucherCtxKey{}, &cp)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequirePayment wraps a single http.Handler with NyxSynth ML-DSA-65 HTTP 402 enforcement in 1 line.
func RequirePayment(ver *Verifier, cfg MiddlewareConfig, next http.Handler) http.Handler {
	return Middleware(ver, cfg)(next)
}

// SpendGuardConfig configures a rail-agnostic drop-in Go SpendGuard.
type SpendGuardConfig struct {
	GuardID       string
	Rail          string // e.g. "usd", "eur", "usdc", "stripe", "x402", "nyx"
	Currency      string // e.g. "USD", "USDC", "NYX"
	MaxTotal      string // exact decimal string, e.g. "25.00"
	MaxPerCall    string // exact decimal string, e.g. "2.50"
	Allowlist     []string
	WindowSeconds int64  // optional rolling window duration (>0)
	StatePath     string // optional atomic JSON file path for crash persistence
}

// GuardReservation tracks a single fail-closed reservation across crash/retry boundaries.
type GuardReservation struct {
	IdempotencyKey    string `json:"idempotency_key"`
	Target            string `json:"target"`
	Resource          string `json:"resource"`
	Rail              string `json:"rail"`
	Currency          string `json:"currency"`
	ReservedNanounits int64  `json:"reserved_nanounits"`
	SettledNanounits  *int64 `json:"settled_nanounits,omitempty"`
	Status            string `json:"status"` // "pending" | "confirmed" | "released"
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
	RetryCount        int    `json:"retry_count"`
	ExternalRef       string `json:"external_ref,omitempty"`
}

// GuardKillSwitchEvent is an immutable decision-time snapshot captured at time T.
type GuardKillSwitchEvent struct {
	EventID               string   `json:"event_id"`
	Timestamp             int64    `json:"timestamp"`
	Reason                string   `json:"reason"`
	TriggeredBy           string   `json:"triggered_by"`
	Rail                  string   `json:"rail"`
	Currency              string   `json:"currency"`
	AlreadyRevoked        bool     `json:"already_revoked"`
	SpentNanounits        int64    `json:"spent_nanounits"`
	RemainingNanounits    int64    `json:"remaining_nanounits"`
	PendingIdempotencyKey []string `json:"pending_idempotency_keys"`
	PendingAmountNano     int64    `json:"pending_amount_nanounits"`
	ConfirmedCount        int      `json:"confirmed_count"`
}

// GuardKillSwitchReconciliation is an append-only row recording how an open key resolved after time T.
type GuardKillSwitchReconciliation struct {
	ReconciliationID string `json:"reconciliation_id"`
	ParentEventID    string `json:"parent_event_id"`
	IdempotencyKey   string `json:"idempotency_key"`
	ResolvedAt       int64  `json:"resolved_at"`
	Outcome          string `json:"outcome"` // "settled" | "proven_not_settled"
	SettledNanounits int64  `json:"settled_nanounits"`
	ExternalRef      string `json:"external_ref,omitempty"`
}

type guardSnapshot struct {
	GuardID          string                          `json:"guard_id"`
	Rail             string                          `json:"rail"`
	Currency         string                          `json:"currency"`
	MaxTotalNano     int64                           `json:"max_total_nanounits"`
	MaxPerCallNano   int64                           `json:"max_per_call_nanounits"`
	Allowlist        []string                        `json:"allowlist"`
	WindowSeconds    int64                           `json:"window_seconds"`
	WindowStartedAt  int64                           `json:"window_started_at"`
	SpentNanounits   int64                           `json:"spent_nanounits"`
	Revoked          bool                            `json:"revoked"`
	Reservations     map[string]*GuardReservation    `json:"reservations"`
	KillSwitchEvents []GuardKillSwitchEvent          `json:"kill_switch_events"`
	Reconciliations  []GuardKillSwitchReconciliation `json:"kill_switch_reconciliations"`
}

// SpendGuard enforces per-call caps, cumulative caps, allowlists, crash-safe pending locks,
// 3-state reconciliation, and an instant kill switch for ANY payment rail today (USD/USDC/API)
// with a 1-line switch to native NYX settlement.
type SpendGuard struct {
	mu               sync.Mutex
	guardID          string
	rail             string
	currency         string
	maxTotalNano     int64
	maxPerCallNano   int64
	allowlist        []string
	windowSeconds    int64
	windowStartedAt  int64
	spentNanounits   int64
	revoked          bool
	statePath        string
	reservations     map[string]*GuardReservation
	killSwitchEvents []GuardKillSwitchEvent
	reconciliations  []GuardKillSwitchReconciliation
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewSpendGuard initializes (or reloads from StatePath) a rail-agnostic Go SpendGuard.
func NewSpendGuard(cfg SpendGuardConfig) (*SpendGuard, error) {
	rail := strings.ToLower(strings.TrimSpace(cfg.Rail))
	if rail == "" {
		rail = "usd"
	}
	currency := strings.ToUpper(strings.TrimSpace(cfg.Currency))
	if currency == "" {
		currency = strings.ToUpper(rail)
	}
	maxTotal, err := ParseAmountToNanounits(cfg.MaxTotal)
	if err != nil || maxTotal <= 0 {
		return nil, ErrGuardInvalidConfig
	}
	maxPerCall, err := ParseAmountToNanounits(cfg.MaxPerCall)
	if err != nil || maxPerCall <= 0 || maxPerCall > maxTotal {
		return nil, ErrGuardInvalidConfig
	}
	if cfg.WindowSeconds < 0 {
		return nil, ErrGuardInvalidConfig
	}
	allow := make([]string, 0, len(cfg.Allowlist))
	for _, a := range cfg.Allowlist {
		n := strings.ToLower(strings.TrimSpace(a))
		if n != "" {
			allow = append(allow, n)
		}
	}
	slices.Sort(allow)
	allow = slices.Compact(allow)

	gid := strings.TrimSpace(cfg.GuardID)
	if gid == "" {
		gid = "nyxguard_" + randomHex(8)
	}
	g := &SpendGuard{
		guardID:         gid,
		rail:            rail,
		currency:        currency,
		maxTotalNano:    maxTotal,
		maxPerCallNano:  maxPerCall,
		allowlist:       allow,
		windowSeconds:   cfg.WindowSeconds,
		windowStartedAt: time.Now().Unix(),
		statePath:       strings.TrimSpace(cfg.StatePath),
		reservations:    make(map[string]*GuardReservation),
	}
	if g.statePath != "" {
		if err := g.loadLocked(); err != nil {
			return nil, err
		}
	}
	return g, nil
}

func (g *SpendGuard) loadLocked() error {
	raw, err := os.ReadFile(g.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return g.persistLocked()
	}
	if err != nil {
		return err
	}
	var snap guardSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	g.guardID = snap.GuardID
	g.rail = snap.Rail
	g.currency = snap.Currency
	g.maxTotalNano = snap.MaxTotalNano
	g.maxPerCallNano = snap.MaxPerCallNano
	g.allowlist = snap.Allowlist
	g.windowSeconds = snap.WindowSeconds
	g.windowStartedAt = snap.WindowStartedAt
	g.spentNanounits = snap.SpentNanounits
	g.revoked = snap.Revoked
	if snap.Reservations != nil {
		g.reservations = snap.Reservations
	} else {
		g.reservations = make(map[string]*GuardReservation)
	}
	g.killSwitchEvents = snap.KillSwitchEvents
	g.reconciliations = snap.Reconciliations
	return nil
}

func (g *SpendGuard) persistLocked() error {
	if g.statePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(g.statePath), 0o700); err != nil {
		return err
	}
	snap := guardSnapshot{
		GuardID:          g.guardID,
		Rail:             g.rail,
		Currency:         g.currency,
		MaxTotalNano:     g.maxTotalNano,
		MaxPerCallNano:   g.maxPerCallNano,
		Allowlist:        g.allowlist,
		WindowSeconds:    g.windowSeconds,
		WindowStartedAt:  g.windowStartedAt,
		SpentNanounits:   g.spentNanounits,
		Revoked:          g.revoked,
		Reservations:     g.reservations,
		KillSwitchEvents: g.killSwitchEvents,
		Reconciliations:  g.reconciliations,
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := g.statePath + ".tmp." + randomHex(4)
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, g.statePath)
}

func (g *SpendGuard) maybeResetWindowLocked(now int64) {
	if g.windowSeconds <= 0 {
		return
	}
	if now >= g.windowStartedAt+g.windowSeconds {
		var pendingSum int64
		for _, r := range g.reservations {
			if r.Status == "pending" {
				pendingSum += r.ReservedNanounits
			}
		}
		elapsed := (now - g.windowStartedAt) / g.windowSeconds
		g.windowStartedAt += elapsed * g.windowSeconds
		g.spentNanounits = pendingSum
	}
}

func (g *SpendGuard) remainingLocked() int64 {
	if g.revoked || g.spentNanounits >= g.maxTotalNano {
		return 0
	}
	return g.maxTotalNano - g.spentNanounits
}

// SwitchRail switches the configured settlement rail (e.g. "usd" -> "nyx") without changing caller code.
func (g *SpendGuard) SwitchRail(rail, currency string) error {
	r := strings.ToLower(strings.TrimSpace(rail))
	if r == "" {
		return ErrGuardInvalidConfig
	}
	c := strings.ToUpper(strings.TrimSpace(currency))
	if c == "" {
		c = strings.ToUpper(r)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rail = r
	g.currency = c
	return g.persistLocked()
}

// Reserve atomically locks spend headroom before dispatching an external API or tool call.
func (g *SpendGuard) Reserve(idempotencyKey, target, resource, amount string) (*GuardReservation, error) {
	key := strings.TrimSpace(idempotencyKey)
	normTarget := strings.ToLower(strings.TrimSpace(target))
	if key == "" || normTarget == "" {
		return nil, ErrGuardInvalidConfig
	}
	amt, err := ParseAmountToNanounits(amount)
	if err != nil || amt <= 0 {
		return nil, ErrGuardInvalidAmount
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now().Unix()
	g.maybeResetWindowLocked(now)

	retryCount := 0
	if prev, ok := g.reservations[key]; ok {
		if prev.Status == "confirmed" {
			return nil, ErrGuardAlreadySettled
		}
		if prev.Status == "pending" {
			return nil, ErrGuardPendingLocked
		}
		retryCount = prev.RetryCount + 1
	}
	if g.revoked {
		return nil, ErrGuardRevoked
	}
	if len(g.allowlist) > 0 && !slices.Contains(g.allowlist, normTarget) {
		return nil, ErrGuardTargetBlocked
	}
	if amt > g.maxPerCallNano {
		return nil, ErrGuardPerCallCap
	}
	if amt > g.maxTotalNano-g.spentNanounits {
		return nil, ErrGuardBudgetExhaust
	}

	g.spentNanounits += amt
	res := &GuardReservation{
		IdempotencyKey:    key,
		Target:            normTarget,
		Resource:          resource,
		Rail:              g.rail,
		Currency:          g.currency,
		ReservedNanounits: amt,
		Status:            "pending",
		CreatedAt:         now,
		UpdatedAt:         now,
		RetryCount:        retryCount,
	}
	g.reservations[key] = res
	if err := g.persistLocked(); err != nil {
		return nil, err
	}
	cp := *res
	return &cp, nil
}

func (g *SpendGuard) findOpenKillSwitchParentLocked(key string) string {
	for i := len(g.killSwitchEvents) - 1; i >= 0; i-- {
		if slices.Contains(g.killSwitchEvents[i].PendingIdempotencyKey, key) {
			return g.killSwitchEvents[i].EventID
		}
	}
	return ""
}

// Confirm finalizes a pending reservation, refunding unused headroom if actualAmount is smaller.
func (g *SpendGuard) Confirm(idempotencyKey, actualAmount, externalRef string) (*GuardReservation, error) {
	key := strings.TrimSpace(idempotencyKey)
	g.mu.Lock()
	defer g.mu.Unlock()
	res, ok := g.reservations[key]
	if !ok {
		return nil, ErrGuardUnknownKey
	}
	if res.Status == "released" {
		return nil, errors.New("x402: cannot confirm already released reservation")
	}
	if res.Status == "confirmed" {
		cp := *res
		return &cp, nil
	}
	settled := res.ReservedNanounits
	if strings.TrimSpace(actualAmount) != "" {
		parsed, err := ParseAmountToNanounits(actualAmount)
		if err != nil {
			return nil, err
		}
		settled = parsed
	}
	delta := settled - res.ReservedNanounits
	if delta > 0 {
		g.spentNanounits += delta
	} else if delta < 0 {
		if -delta >= g.spentNanounits {
			g.spentNanounits = 0
		} else {
			g.spentNanounits += delta
		}
	}
	now := time.Now().Unix()
	res.SettledNanounits = &settled
	res.Status = "confirmed"
	res.UpdatedAt = now
	res.ExternalRef = strings.TrimSpace(externalRef)

	if parentID := g.findOpenKillSwitchParentLocked(key); parentID != "" {
		g.reconciliations = append(g.reconciliations, GuardKillSwitchReconciliation{
			ReconciliationID: randomHex(12),
			ParentEventID:    parentID,
			IdempotencyKey:   key,
			ResolvedAt:       now,
			Outcome:          "settled",
			SettledNanounits: settled,
			ExternalRef:      res.ExternalRef,
		})
	}
	if err := g.persistLocked(); err != nil {
		return nil, err
	}
	cp := *res
	return &cp, nil
}

// Release frees a pending reservation strictly after proving upstream non-settlement.
func (g *SpendGuard) Release(idempotencyKey, externalRef string) (*GuardReservation, error) {
	key := strings.TrimSpace(idempotencyKey)
	g.mu.Lock()
	defer g.mu.Unlock()
	res, ok := g.reservations[key]
	if !ok {
		return nil, ErrGuardUnknownKey
	}
	if res.Status != "pending" {
		return nil, errors.New("x402: can only release pending reservation")
	}
	now := time.Now().Unix()
	zero := int64(0)
	res.Status = "released"
	res.SettledNanounits = &zero
	res.UpdatedAt = now
	res.ExternalRef = strings.TrimSpace(externalRef)
	if res.ReservedNanounits >= g.spentNanounits {
		g.spentNanounits = 0
	} else {
		g.spentNanounits -= res.ReservedNanounits
	}
	if parentID := g.findOpenKillSwitchParentLocked(key); parentID != "" {
		g.reconciliations = append(g.reconciliations, GuardKillSwitchReconciliation{
			ReconciliationID: randomHex(12),
			ParentEventID:    parentID,
			IdempotencyKey:   key,
			ResolvedAt:       now,
			Outcome:          "proven_not_settled",
			SettledNanounits: 0,
			ExternalRef:      res.ExternalRef,
		})
	}
	if err := g.persistLocked(); err != nil {
		return nil, err
	}
	cp := *res
	return &cp, nil
}

// Reconcile resolves an ambiguous pending reservation via explicit 3-state lookup.
func (g *SpendGuard) Reconcile(idempotencyKey, outcome, actualAmount, externalRef string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "settled":
		_, err := g.Confirm(idempotencyKey, actualAmount, externalRef)
		return "replay_stored_result", err
	case "proven_not_settled":
		_, err := g.Release(idempotencyKey, externalRef)
		return "safe_to_retry", err
	case "could_not_check":
		g.mu.Lock()
		defer g.mu.Unlock()
		res, ok := g.reservations[strings.TrimSpace(idempotencyKey)]
		if !ok {
			return "", ErrGuardUnknownKey
		}
		if res.Status != "pending" {
			return "already_terminal", nil
		}
		return "stay_locked_unknown", nil
	default:
		return "", ErrGuardInvalidOutcome
	}
}

// KillSwitch permanently revokes future spend and appends an immutable time-T audit snapshot.
func (g *SpendGuard) KillSwitch(reason, triggeredBy string) (GuardKillSwitchEvent, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now().Unix()
	var pendingKeys []string
	var pendingSum int64
	confirmedCount := 0
	for k, r := range g.reservations {
		switch r.Status {
		case "pending":
			pendingKeys = append(pendingKeys, k)
			pendingSum += r.ReservedNanounits
		case "confirmed":
			confirmedCount++
		}
	}
	slices.Sort(pendingKeys)
	if strings.TrimSpace(reason) == "" {
		reason = "manual_revoke"
	}
	if strings.TrimSpace(triggeredBy) == "" {
		triggeredBy = "operator"
	}
	ev := GuardKillSwitchEvent{
		EventID:               randomHex(12),
		Timestamp:             now,
		Reason:                strings.TrimSpace(reason),
		TriggeredBy:           strings.TrimSpace(triggeredBy),
		Rail:                  g.rail,
		Currency:              g.currency,
		AlreadyRevoked:        g.revoked,
		SpentNanounits:        g.spentNanounits,
		RemainingNanounits:    g.remainingLocked(),
		PendingIdempotencyKey: pendingKeys,
		PendingAmountNano:     pendingSum,
		ConfirmedCount:        confirmedCount,
	}
	g.revoked = true
	g.killSwitchEvents = append(g.killSwitchEvents, ev)
	if err := g.persistLocked(); err != nil {
		return ev, err
	}
	return ev, nil
}

// Status returns a snapshot of current rail, spend headroom, active state, and pending count.
func (g *SpendGuard) Status() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maybeResetWindowLocked(time.Now().Unix())
	pending := 0
	for _, r := range g.reservations {
		if r.Status == "pending" {
			pending++
		}
	}
	return map[string]any{
		"guard_id":                    g.guardID,
		"rail":                        g.rail,
		"currency":                    g.currency,
		"active":                      !g.revoked,
		"revoked":                     g.revoked,
		"spent_nanounits":             g.spentNanounits,
		"spent":                       FormatNanounits(g.spentNanounits),
		"remaining_nanounits":         g.remainingLocked(),
		"remaining":                   FormatNanounits(g.remainingLocked()),
		"pending_count":               pending,
		"kill_switch_events_count":    len(g.killSwitchEvents),
		"kill_switch_reconciliations": len(g.reconciliations),
	}
}

// GuardedRoundTripper wraps any http.RoundTripper so `&http.Client{Transport: NewGuardedRoundTripper(...)}`
// enforces hard spend caps, host allowlists, idempotency locks, and kill switches in 1 line.
type GuardedRoundTripper struct {
	Guard       *SpendGuard
	Base        http.RoundTripper
	DefaultCost string
	CostFunc    func(r *http.Request) string
}

// NewGuardedRoundTripper constructs a drop-in http.RoundTripper protected by guard.
func NewGuardedRoundTripper(guard *SpendGuard, base http.RoundTripper, defaultCost string, costFn func(r *http.Request) string) *GuardedRoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &GuardedRoundTripper{
		Guard:       guard,
		Base:        base,
		DefaultCost: defaultCost,
		CostFunc:    costFn,
	}
}

// RoundTrip reserves spend headroom before sending the HTTP request, confirms on 2xx,
// auto-releases strictly on 400/401/403/404/422, and fails closed on timeouts or 5xx.
func (rt *GuardedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.Guard == nil {
		return nil, ErrGuardInvalidConfig
	}
	cost := strings.TrimSpace(req.Header.Get("X-NYX-Max-Cost"))
	if cost == "" && rt.CostFunc != nil {
		cost = strings.TrimSpace(rt.CostFunc(req))
	}
	if cost == "" {
		cost = strings.TrimSpace(rt.DefaultCost)
	}
	idemKey := strings.TrimSpace(req.Header.Get("Idempotency-Key"))
	if idemKey == "" {
		h := sha3.New256()
		h.Write([]byte(req.Method + "|" + req.URL.String() + "|" + randomHex(8)))
		idemKey = "nyx_" + hex.EncodeToString(h.Sum(nil)[:12])
	}
	host := strings.ToLower(req.URL.Hostname())
	if _, err := rt.Guard.Reserve(idemKey, host, req.URL.Path, cost); err != nil {
		return nil, err
	}

	cloned := req.Clone(req.Context())
	cloned.Header.Set("Idempotency-Key", idemKey)
	cloned.Header.Set("X-NYX-Guard-Rail", rt.Guard.rail)

	resp, err := rt.Base.RoundTrip(cloned)
	if err != nil {
		// Timeout or transport error: fail closed (stays pending until reconciled).
		return nil, err
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		_, _ = rt.Guard.Confirm(idemKey, "", resp.Header.Get("X-Request-Id"))
	case resp.StatusCode == http.StatusBadRequest ||
		resp.StatusCode == http.StatusUnauthorized ||
		resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusNotFound ||
		resp.StatusCode == http.StatusUnprocessableEntity:
		_, _ = rt.Guard.Release(idemKey, fmt.Sprintf("http_%d", resp.StatusCode))
	}
	return resp, nil
}
