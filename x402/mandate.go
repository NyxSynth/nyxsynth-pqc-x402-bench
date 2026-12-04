// Package x402 implements a standalone demonstration of NyxSynth's post-quantum
// HTTP 402 (Payment Required) settlement flow:
//   - Offline Master ML-DSA-65 key signing a scoped AgentMandate
//   - Ephemeral Agent ML-DSA-65 key signing metered HTTP 402 vouchers
//   - Hard guardrail enforcement (per-TX cap, total cap, allowlist, expiry, anti-replay)
//   - 1-block style immediate master-key kill-switch revocation
//   - Micro-batch net-delta settlement with exact integer uNYX (1e-6) 70/20/10 fee split
package x402

import (
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/NyxSynth/nyxsynth-pqc-x402-bench/pqc"
)

const (
	// UNYXPerNYX defines exact integer micro-unit scaling (1 NYX = 1,000,000 uNYX).
	UNYXPerNYX int64 = 1_000_000
	// ProtocolFeeBps is the 5% (500 bps) protocol fee split 70/20/10 across validator/burn/treasury.
	ProtocolFeeBps int64 = 500
)

var (
	ErrMandateNotFound   = errors.New("x402: mandate not registered")
	ErrMandateRevoked    = errors.New("x402: mandate permanently revoked by master kill-switch")
	ErrMandateExpired    = errors.New("x402: mandate expired at current block height")
	ErrRecipientBlocked  = errors.New("x402: recipient not in mandate allowlist")
	ErrPerTXCapExceeded  = errors.New("x402: voucher exceeds mandate max_per_tx_unyx")
	ErrTotalCapExceeded  = errors.New("x402: cumulative spend exceeds mandate max_total_unyx")
	ErrNonceReplayed     = errors.New("x402: voucher nonce already consumed")
	ErrInvalidMandateSig = errors.New("x402: invalid master ML-DSA-65 signature on mandate")
	ErrInvalidVoucherSig = errors.New("x402: invalid agent ML-DSA-65 signature on voucher")
	ErrInvalidRevokeSig  = errors.New("x402: invalid master ML-DSA-65 signature on revocation")
)

// AgentMandate binds an ephemeral agent ML-DSA-65 key to hard spend constraints
// signed by the offline master ML-DSA-65 treasury key.
type AgentMandate struct {
	MandateID         string   `json:"mandate_id"`
	MasterAddress     string   `json:"master_address"`
	MasterPubKeyB64   string   `json:"master_pub_key_b64"`
	AgentAddress      string   `json:"agent_address"`
	AgentPubKeyB64    string   `json:"agent_pub_key_b64"`
	MaxTotalUNYX      int64    `json:"max_total_unyx"`
	MaxPerTXUNYX      int64    `json:"max_per_tx_unyx"`
	AllowedRecipients []string `json:"allowed_recipients"`
	ExpiryBlock       uint64   `json:"expiry_block"`
	MasterSigB64      string   `json:"master_sig_b64"`
}

func (m *AgentMandate) signingBytes() []byte {
	canon := fmt.Sprintf("NYX-MANDATE-V1|%s|%s|%s|%d|%d|%s|%d",
		m.MandateID,
		m.MasterAddress,
		m.AgentAddress,
		m.MaxTotalUNYX,
		m.MaxPerTXUNYX,
		strings.Join(m.AllowedRecipients, ","),
		m.ExpiryBlock,
	)
	return []byte(canon)
}

// IssueMandate constructs and signs a scoped AgentMandate with the master ML-DSA-65 key.
func IssueMandate(master, agent *pqc.KeyPairMLDSA65, maxTotalUNYX, maxPerTXUNYX int64, allowlist []string, expiryBlock uint64) (*AgentMandate, error) {
	sortedAllow := append([]string(nil), allowlist...)
	slices.Sort(sortedAllow)
	idHash := sha3.Sum256([]byte(fmt.Sprintf("%s:%s:%d:%d:%d",
		master.Address, agent.Address, maxTotalUNYX, maxPerTXUNYX, expiryBlock)))
	m := &AgentMandate{
		MandateID:         hex.EncodeToString(idHash[:16]),
		MasterAddress:     master.Address,
		MasterPubKeyB64:   base64.StdEncoding.EncodeToString(master.Public.Bytes()),
		AgentAddress:      agent.Address,
		AgentPubKeyB64:    base64.StdEncoding.EncodeToString(agent.Public.Bytes()),
		MaxTotalUNYX:      maxTotalUNYX,
		MaxPerTXUNYX:      maxPerTXUNYX,
		AllowedRecipients: sortedAllow,
		ExpiryBlock:       expiryBlock,
	}
	sig, err := pqc.SignMLDSA65(master.Private, m.signingBytes())
	if err != nil {
		return nil, err
	}
	m.MasterSigB64 = base64.StdEncoding.EncodeToString(sig)
	return m, nil
}

// Voucher represents a single metered HTTP 402 payment signed by the delegated agent key.
type Voucher struct {
	MandateID  string `json:"mandate_id"`
	Recipient  string `json:"recipient"`
	Resource   string `json:"resource"`
	AmountUNYX int64  `json:"amount_unyx"`
	Nonce      uint64 `json:"nonce"`
	AgentSig   string `json:"agent_sig_b64"`
}

func (v *Voucher) signingBytes() []byte {
	return []byte(fmt.Sprintf("NYX-X402-VOUCHER-V1|%s|%s|%s|%d|%d",
		v.MandateID, v.Recipient, v.Resource, v.AmountUNYX, v.Nonce))
}

// SignVoucher signs a metered HTTP 402 voucher using the delegated agent ML-DSA-65 key.
func SignVoucher(agent *pqc.KeyPairMLDSA65, mandateID, recipient, resource string, amountUNYX int64, nonce uint64) (*Voucher, error) {
	v := &Voucher{
		MandateID:  mandateID,
		Recipient:  recipient,
		Resource:   resource,
		AmountUNYX: amountUNYX,
		Nonce:      nonce,
	}
	sig, err := pqc.SignMLDSA65(agent.Private, v.signingBytes())
	if err != nil {
		return nil, err
	}
	v.AgentSig = base64.StdEncoding.EncodeToString(sig)
	return v, nil
}

// MandateRevocation is an on-chain kill-switch payload signed by the offline master key.
type MandateRevocation struct {
	MandateID    string `json:"mandate_id"`
	Reason       string `json:"reason"`
	MasterSigB64 string `json:"master_sig_b64"`
}

func (r *MandateRevocation) signingBytes() []byte {
	return []byte(fmt.Sprintf("NYX-AGENT-MANDATE-REVOKE-V1|%s|%s", r.MandateID, r.Reason))
}

// SignRevocation creates a master-key kill-switch revocation payload.
func SignRevocation(master *pqc.KeyPairMLDSA65, mandateID, reason string) (*MandateRevocation, error) {
	r := &MandateRevocation{MandateID: mandateID, Reason: reason}
	sig, err := pqc.SignMLDSA65(master.Private, r.signingBytes())
	if err != nil {
		return nil, err
	}
	r.MasterSigB64 = base64.StdEncoding.EncodeToString(sig)
	return r, nil
}

// SettlementSplit records exact integer uNYX conservation across provider and 70/20/10 fee sinks.
type SettlementSplit struct {
	BatchHash      string `json:"batch_hash"`
	VoucherCount   int    `json:"voucher_count"`
	Recipient      string `json:"recipient"`
	GrossUNYX      int64  `json:"gross_unyx"`
	ProviderUNYX   int64  `json:"provider_unyx"`
	ValidatorUNYX  int64  `json:"validator_70_unyx"`
	BurnUNYX       int64  `json:"burn_20_unyx"`
	TreasuryUNYX   int64  `json:"treasury_10_unyx"`
	RawSigBytes    int    `json:"raw_sig_bytes"`
	NetCommitBytes int    `json:"net_commit_bytes"`
}

type mandateState struct {
	mandate   *AgentMandate
	masterPub []byte
	agentPub  []byte
	spentUNYX int64
	revoked   bool
	usedNonce map[uint64]struct{}
}

// Verifier enforces mandate scopes, anti-replay nonces, ML-DSA-65 signatures, and kill-switch revocations.
type Verifier struct {
	mu           sync.Mutex
	currentBlock uint64
	mandates     map[string]*mandateState
}

// NewVerifier initializes a Verifier at the given block height.
func NewVerifier(startBlock uint64) *Verifier {
	return &Verifier{
		currentBlock: startBlock,
		mandates:     make(map[string]*mandateState),
	}
}

// RegisterMandate verifies the master ML-DSA-65 signature and activates a scoped mandate.
func (ver *Verifier) RegisterMandate(m *AgentMandate) error {
	masterPub, err := base64.StdEncoding.DecodeString(m.MasterPubKeyB64)
	if err != nil {
		return ErrInvalidMandateSig
	}
	agentPub, err := base64.StdEncoding.DecodeString(m.AgentPubKeyB64)
	if err != nil {
		return ErrInvalidMandateSig
	}
	if pqc.DeriveAddress(masterPub) != m.MasterAddress || pqc.DeriveAddress(agentPub) != m.AgentAddress {
		return ErrInvalidMandateSig
	}
	sig, err := base64.StdEncoding.DecodeString(m.MasterSigB64)
	if err != nil {
		return ErrInvalidMandateSig
	}
	if err := pqc.VerifyMLDSA65(masterPub, m.signingBytes(), sig); err != nil {
		return ErrInvalidMandateSig
	}

	ver.mu.Lock()
	defer ver.mu.Unlock()
	ver.mandates[m.MandateID] = &mandateState{
		mandate:   m,
		masterPub: masterPub,
		agentPub:  agentPub,
		usedNonce: make(map[uint64]struct{}),
	}
	return nil
}

// ApplyRevocation permanently revokes a mandate after verifying the master ML-DSA-65 signature.
func (ver *Verifier) ApplyRevocation(rev *MandateRevocation) error {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	st, ok := ver.mandates[rev.MandateID]
	if !ok {
		return ErrMandateNotFound
	}
	sig, err := base64.StdEncoding.DecodeString(rev.MasterSigB64)
	if err != nil {
		return ErrInvalidRevokeSig
	}
	if err := pqc.VerifyMLDSA65(st.masterPub, rev.signingBytes(), sig); err != nil {
		return ErrInvalidRevokeSig
	}
	st.revoked = true
	return nil
}

// VerifyVoucher checks mandate guardrails, anti-replay nonce, and agent ML-DSA-65 signature.
func (ver *Verifier) VerifyVoucher(v *Voucher) error {
	if v.AmountUNYX <= 0 {
		return errors.New("x402: amount must be positive")
	}
	ver.mu.Lock()
	defer ver.mu.Unlock()
	st, ok := ver.mandates[v.MandateID]
	if !ok {
		return ErrMandateNotFound
	}
	if st.revoked {
		return ErrMandateRevoked
	}
	if ver.currentBlock > st.mandate.ExpiryBlock {
		return ErrMandateExpired
	}
	if !slices.Contains(st.mandate.AllowedRecipients, v.Recipient) {
		return ErrRecipientBlocked
	}
	if v.AmountUNYX > st.mandate.MaxPerTXUNYX {
		return ErrPerTXCapExceeded
	}
	if st.spentUNYX+v.AmountUNYX > st.mandate.MaxTotalUNYX {
		return ErrTotalCapExceeded
	}
	if _, exists := st.usedNonce[v.Nonce]; exists {
		return ErrNonceReplayed
	}
	sig, err := base64.StdEncoding.DecodeString(v.AgentSig)
	if err != nil {
		return ErrInvalidVoucherSig
	}
	if err := pqc.VerifyMLDSA65(st.agentPub, v.signingBytes(), sig); err != nil {
		return ErrInvalidVoucherSig
	}
	st.usedNonce[v.Nonce] = struct{}{}
	st.spentUNYX += v.AmountUNYX
	return nil
}

// SettleMicroBatch verifies a burst of vouchers to a single recipient atomically and compresses them
// into one net-delta settlement receipt with exact integer uNYX 70/20/10 fee conservation.
// If any voucher fails verification, no mandate nonce or spend state is mutated.
func (ver *Verifier) SettleMicroBatch(vouchers []*Voucher) (*SettlementSplit, error) {
	if len(vouchers) == 0 {
		return nil, errors.New("x402: empty voucher batch")
	}
	recipient := vouchers[0].Recipient

	ver.mu.Lock()
	defer ver.mu.Unlock()

	type stagedOp struct {
		st     *mandateState
		nonce  uint64
		amount int64
	}
	staged := make([]stagedOp, 0, len(vouchers))
	stagedNonces := make(map[string]map[uint64]struct{})
	stagedSpend := make(map[string]int64)

	var gross int64
	h := sha3.New256()
	for _, v := range vouchers {
		if v.Recipient != recipient {
			return nil, errors.New("x402: batch must target a single recipient")
		}
		if v.AmountUNYX <= 0 {
			return nil, errors.New("x402: amount must be positive")
		}
		st, ok := ver.mandates[v.MandateID]
		if !ok {
			return nil, ErrMandateNotFound
		}
		if st.revoked {
			return nil, ErrMandateRevoked
		}
		if ver.currentBlock > st.mandate.ExpiryBlock {
			return nil, ErrMandateExpired
		}
		if !slices.Contains(st.mandate.AllowedRecipients, v.Recipient) {
			return nil, ErrRecipientBlocked
		}
		if v.AmountUNYX > st.mandate.MaxPerTXUNYX {
			return nil, ErrPerTXCapExceeded
		}
		if st.spentUNYX+stagedSpend[v.MandateID]+v.AmountUNYX > st.mandate.MaxTotalUNYX {
			return nil, ErrTotalCapExceeded
		}
		if _, exists := st.usedNonce[v.Nonce]; exists {
			return nil, ErrNonceReplayed
		}
		if mNonces, ok := stagedNonces[v.MandateID]; ok {
			if _, exists := mNonces[v.Nonce]; exists {
				return nil, ErrNonceReplayed
			}
		} else {
			stagedNonces[v.MandateID] = make(map[uint64]struct{})
		}
		sig, err := base64.StdEncoding.DecodeString(v.AgentSig)
		if err != nil {
			return nil, ErrInvalidVoucherSig
		}
		if err := pqc.VerifyMLDSA65(st.agentPub, v.signingBytes(), sig); err != nil {
			return nil, ErrInvalidVoucherSig
		}
		stagedNonces[v.MandateID][v.Nonce] = struct{}{}
		stagedSpend[v.MandateID] += v.AmountUNYX
		staged = append(staged, stagedOp{st: st, nonce: v.Nonce, amount: v.AmountUNYX})
		gross += v.AmountUNYX
		h.Write(v.signingBytes())
	}

	// Commit atomically only after every voucher in the batch passes.
	for _, op := range staged {
		op.st.usedNonce[op.nonce] = struct{}{}
		op.st.spentUNYX += op.amount
	}

	totalFee := (gross * ProtocolFeeBps) / 10_000
	provider := gross - totalFee
	validator := (totalFee * 70) / 100
	burn := (totalFee * 20) / 100
	treasury := totalFee - validator - burn // exact integer conservation: provider + validator + burn + treasury == gross

	return &SettlementSplit{
		BatchHash:      hex.EncodeToString(h.Sum(nil)[:8]),
		VoucherCount:   len(vouchers),
		Recipient:      recipient,
		GrossUNYX:      gross,
		ProviderUNYX:   provider,
		ValidatorUNYX:  validator,
		BurnUNYX:       burn,
		TreasuryUNYX:   treasury,
		RawSigBytes:    len(vouchers) * pqc.MLDSA65SignatureSize,
		NetCommitBytes: pqc.MLDSA65SignatureSize + 96,
	}, nil
}

// NewHTTP402Handler wraps a protected handler with native HTTP 402 (Payment Required) enforcement.
func NewHTTP402Handler(ver *Verifier, recipient, resource string, priceUNYX int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawHeader := r.Header.Get("X-Payment-Voucher")
		if rawHeader == "" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Payment-Protocol", "nyxsynth-x402-v1")
			w.Header().Set("X-Payment-Scheme", "FIPS-204-ML-DSA-65")
			w.Header().Set("X-Payment-Recipient", recipient)
			w.Header().Set("X-Payment-Amount-uNYX", strconv.FormatInt(priceUNYX, 10))
			w.WriteHeader(http.StatusPaymentRequired)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":       "payment_required",
				"protocol":    "nyxsynth-x402-v1",
				"scheme":      "ML-DSA-65",
				"recipient":   recipient,
				"resource":    resource,
				"amount_unyx": priceUNYX,
			})
			return
		}

		decoded, err := base64.StdEncoding.DecodeString(rawHeader)
		if err != nil {
			http.Error(w, "malformed X-Payment-Voucher header", http.StatusBadRequest)
			return
		}
		var v Voucher
		if err := json.Unmarshal(decoded, &v); err != nil {
			http.Error(w, "invalid voucher JSON", http.StatusBadRequest)
			return
		}
		if v.Recipient != recipient || v.Resource != resource || v.AmountUNYX < priceUNYX {
			http.Error(w, "voucher does not satisfy HTTP 402 price/recipient challenge", http.StatusPaymentRequired)
			return
		}
		if err := ver.VerifyVoucher(&v); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		next.ServeHTTP(w, r)
	})
}
