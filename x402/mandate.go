// Package x402 implements a standalone demonstration of NyxSynth's post-quantum
// HTTP 402 (Payment Required) settlement flow:
//   - Offline Master ML-DSA-65 key signing a scoped AgentMandate
//   - Ephemeral Agent ML-DSA-65 key signing metered HTTP 402 vouchers
//   - Hard guardrail enforcement (per-TX cap, total cap, allowlist, expiry, funding escrow, anti-replay)
//   - 1-block style immediate master-key kill-switch revocation
//   - Micro-batch net-delta settlement with exact overflow-safe integer uNYX (1e-6) 70/20/10 fee split
package x402

import (
	"context"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/bits"
	"net/http"
	"slices"
	"strconv"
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
	ErrMandateNotFound          = errors.New("x402: mandate not registered")
	ErrMandateAlreadyRegistered = errors.New("x402: mandate already registered")
	ErrMandateIDMismatch        = errors.New("x402: mandate_id does not match canonical master-bound digest")
	ErrMandateInvalid           = errors.New("x402: invalid mandate parameters")
	ErrMandateRevoked           = errors.New("x402: mandate permanently revoked by master kill-switch")
	ErrMandateExpired           = errors.New("x402: mandate expired at current block height")
	ErrMandateNotExpired        = errors.New("x402: mandate has not expired yet")
	ErrRecipientBlocked         = errors.New("x402: recipient not in mandate allowlist")
	ErrPerTXCapExceeded         = errors.New("x402: voucher exceeds mandate max_per_tx_unyx")
	ErrTotalCapExceeded         = errors.New("x402: cumulative spend exceeds mandate max_total_unyx")
	ErrAmountOverflow           = errors.New("x402: integer amount overflow")
	ErrInsufficientFunds        = errors.New("x402: master account has insufficient balance to fund mandate")
	ErrBlockHeightRegression    = errors.New("x402: block height cannot move backwards")
	ErrNoPendingVouchers        = errors.New("x402: no pending verified vouchers to settle for recipient")
	ErrNonceReplayed            = errors.New("x402: voucher nonce already consumed")
	ErrInvalidMandateSig        = errors.New("x402: invalid master ML-DSA-65 signature on mandate")
	ErrInvalidVoucherSig        = errors.New("x402: invalid agent ML-DSA-65 signature on voucher")
	ErrInvalidRevokeSig         = errors.New("x402: invalid master ML-DSA-65 signature on revocation")
)

type voucherCtxKey struct{}

// VoucherFromContext returns the verified HTTP 402 voucher attached by NewHTTP402Handler.
func VoucherFromContext(ctx context.Context) (*Voucher, bool) {
	v, ok := ctx.Value(voucherCtxKey{}).(*Voucher)
	if !ok || v == nil {
		return nil, false
	}
	cp := *v
	return &cp, true
}

func appendLenBytes(dst []byte, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

func appendLenString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func appendStringSlice(dst []byte, items []string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(items)))
	for _, item := range items {
		dst = appendLenString(dst, item)
	}
	return dst
}

// mulDivInt64 computes floor((a * b) / denom) for non-negative int64 values
// using 128-bit unsigned arithmetic so intermediate products never overflow int64.
func mulDivInt64(a, b, denom int64) int64 {
	if a <= 0 || b <= 0 || denom <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(a), uint64(b))
	q, _ := bits.Div64(hi, lo, uint64(denom))
	return int64(q)
}

func sortedUniqueRecipients(allowlist []string) []string {
	out := append([]string(nil), allowlist...)
	slices.Sort(out)
	return slices.Compact(out)
}

// DeriveMandateID deterministically binds a mandate's ID to the master public key,
// agent public key, spend caps, sorted recipient allowlist, and expiry block using
// unambiguous length-prefixed SHA3-256 framing.
func DeriveMandateID(masterPubKey, agentPubKey []byte, maxTotalUNYX, maxPerTXUNYX int64, allowlist []string, expiryBlock uint64) string {
	sorted := sortedUniqueRecipients(allowlist)
	buf := make([]byte, 0, 256+len(masterPubKey)+len(agentPubKey))
	buf = appendLenString(buf, "NYX-MANDATE-ID-V2")
	buf = appendLenBytes(buf, masterPubKey)
	buf = appendLenBytes(buf, agentPubKey)
	buf = binary.BigEndian.AppendUint64(buf, uint64(maxTotalUNYX))
	buf = binary.BigEndian.AppendUint64(buf, uint64(maxPerTXUNYX))
	buf = appendStringSlice(buf, sorted)
	buf = binary.BigEndian.AppendUint64(buf, expiryBlock)
	sum := sha3.Sum256(buf)
	return hex.EncodeToString(sum[:16])
}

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
	sorted := sortedUniqueRecipients(m.AllowedRecipients)
	buf := make([]byte, 0, 256)
	buf = appendLenString(buf, "NYX-MANDATE-V2")
	buf = appendLenString(buf, m.MandateID)
	buf = appendLenString(buf, m.MasterAddress)
	buf = appendLenString(buf, m.MasterPubKeyB64)
	buf = appendLenString(buf, m.AgentAddress)
	buf = appendLenString(buf, m.AgentPubKeyB64)
	buf = binary.BigEndian.AppendUint64(buf, uint64(m.MaxTotalUNYX))
	buf = binary.BigEndian.AppendUint64(buf, uint64(m.MaxPerTXUNYX))
	buf = appendStringSlice(buf, sorted)
	buf = binary.BigEndian.AppendUint64(buf, m.ExpiryBlock)
	return buf
}

// IssueMandate constructs and signs a scoped AgentMandate with the master ML-DSA-65 key.
func IssueMandate(master, agent *pqc.KeyPairMLDSA65, maxTotalUNYX, maxPerTXUNYX int64, allowlist []string, expiryBlock uint64) (*AgentMandate, error) {
	if master == nil || agent == nil || maxTotalUNYX <= 0 || maxPerTXUNYX <= 0 || maxPerTXUNYX > maxTotalUNYX || len(allowlist) == 0 {
		return nil, ErrMandateInvalid
	}
	sortedAllow := sortedUniqueRecipients(allowlist)
	masterPub := master.Public.Bytes()
	agentPub := agent.Public.Bytes()
	m := &AgentMandate{
		MandateID:         DeriveMandateID(masterPub, agentPub, maxTotalUNYX, maxPerTXUNYX, sortedAllow, expiryBlock),
		MasterAddress:     master.Address,
		MasterPubKeyB64:   base64.StdEncoding.EncodeToString(masterPub),
		AgentAddress:      agent.Address,
		AgentPubKeyB64:    base64.StdEncoding.EncodeToString(agentPub),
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
	buf := make([]byte, 0, 128)
	buf = appendLenString(buf, "NYX-X402-VOUCHER-V2")
	buf = appendLenString(buf, v.MandateID)
	buf = appendLenString(buf, v.Recipient)
	buf = appendLenString(buf, v.Resource)
	buf = binary.BigEndian.AppendUint64(buf, uint64(v.AmountUNYX))
	buf = binary.BigEndian.AppendUint64(buf, v.Nonce)
	return buf
}

// SignVoucher signs a metered HTTP 402 voucher using the delegated agent ML-DSA-65 key.
func SignVoucher(agent *pqc.KeyPairMLDSA65, mandateID, recipient, resource string, amountUNYX int64, nonce uint64) (*Voucher, error) {
	if agent == nil || amountUNYX <= 0 {
		return nil, errors.New("x402: agent key and positive amount are required")
	}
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
	buf := make([]byte, 0, 96)
	buf = appendLenString(buf, "NYX-AGENT-MANDATE-REVOKE-V2")
	buf = appendLenString(buf, r.MandateID)
	buf = appendLenString(buf, r.Reason)
	return buf
}

// SignRevocation creates a master-key kill-switch revocation payload.
func SignRevocation(master *pqc.KeyPairMLDSA65, mandateID, reason string) (*MandateRevocation, error) {
	if master == nil {
		return nil, ErrInvalidRevokeSig
	}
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
	mandate      *AgentMandate
	masterPub    []byte
	agentPub     []byte
	settledUNYX  int64
	pendingUNYX  int64
	escrowedUNYX int64
	revoked      bool
	reclaimed    bool
	usedNonce    map[uint64]struct{}
}

func (st *mandateState) remainingCapUNYX() int64 {
	return st.mandate.MaxTotalUNYX - st.settledUNYX - st.pendingUNYX
}

// Verifier enforces mandate scopes, funding escrow, anti-replay nonces, ML-DSA-65 signatures,
// monotonic block expiry, and kill-switch revocations.
type Verifier struct {
	mu             sync.Mutex
	currentBlock   uint64
	mandates       map[string]*mandateState
	balances       map[string]int64
	pending        map[string][]*Voucher
	balanceChecker func(masterAddr string) (int64, error)
}

// NewVerifier initializes a Verifier at the given block height with fail-closed funding escrow enabled.
func NewVerifier(startBlock uint64) *Verifier {
	return &Verifier{
		currentBlock: startBlock,
		mandates:     make(map[string]*mandateState),
		balances:     make(map[string]int64),
		pending:      make(map[string][]*Voucher),
	}
}

// SetBlockHeight monotonically advances the verifier's block height so mandates expire on schedule.
func (ver *Verifier) SetBlockHeight(height uint64) error {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	if height < ver.currentBlock {
		return ErrBlockHeightRegression
	}
	ver.currentBlock = height
	return nil
}

// CurrentBlock returns the verifier's current block height.
func (ver *Verifier) CurrentBlock() uint64 {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	return ver.currentBlock
}

// FundAccount deposits uNYX into an account's available balance for backing scoped mandates.
func (ver *Verifier) FundAccount(address string, amountUNYX int64) error {
	if address == "" || amountUNYX <= 0 {
		return errors.New("x402: address and positive funding amount are required")
	}
	ver.mu.Lock()
	defer ver.mu.Unlock()
	cur := ver.balances[address]
	if amountUNYX > math.MaxInt64-cur {
		return ErrAmountOverflow
	}
	ver.balances[address] = cur + amountUNYX
	return nil
}

// BalanceOf returns an account's unescrowed available uNYX balance.
func (ver *Verifier) BalanceOf(address string) int64 {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	return ver.balances[address]
}

// EscrowedOf returns the currently locked uNYX backing a registered mandate.
func (ver *Verifier) EscrowedOf(mandateID string) int64 {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	st, ok := ver.mandates[mandateID]
	if !ok {
		return 0
	}
	return st.escrowedUNYX
}

// SetBalanceChecker installs an external balance oracle (e.g. chain RPC lookup) for RegisterMandate.
// When nil (default), RegisterMandate enforces funding directly against the verifier's internal escrow balances.
func (ver *Verifier) SetBalanceChecker(fn func(masterAddr string) (int64, error)) {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	ver.balanceChecker = fn
}

// RegisterMandate verifies canonical MandateID master binding, master ML-DSA-65 signature,
// funding escrow, and uniqueness before activating a scoped mandate.
func (ver *Verifier) RegisterMandate(m *AgentMandate) error {
	if m == nil || m.MaxTotalUNYX <= 0 || m.MaxPerTXUNYX <= 0 || m.MaxPerTXUNYX > m.MaxTotalUNYX || len(m.AllowedRecipients) == 0 {
		return ErrMandateInvalid
	}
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
	expectedID := DeriveMandateID(masterPub, agentPub, m.MaxTotalUNYX, m.MaxPerTXUNYX, m.AllowedRecipients, m.ExpiryBlock)
	if m.MandateID != expectedID {
		return ErrMandateIDMismatch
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
	if _, exists := ver.mandates[m.MandateID]; exists {
		return ErrMandateAlreadyRegistered
	}
	if ver.currentBlock > m.ExpiryBlock {
		return ErrMandateExpired
	}

	escrowed := int64(0)
	if ver.balanceChecker != nil {
		var lockedForMaster int64
		for _, existing := range ver.mandates {
			if existing.mandate.MasterAddress == m.MasterAddress && !existing.revoked && !existing.reclaimed {
				if existing.escrowedUNYX > math.MaxInt64-lockedForMaster {
					return ErrAmountOverflow
				}
				lockedForMaster += existing.escrowedUNYX
			}
		}
		avail, err := ver.balanceChecker(m.MasterAddress)
		if err != nil || avail < 0 || avail < lockedForMaster || m.MaxTotalUNYX > avail-lockedForMaster {
			return ErrInsufficientFunds
		}
		escrowed = m.MaxTotalUNYX
	} else {
		avail := ver.balances[m.MasterAddress]
		if avail < m.MaxTotalUNYX {
			return ErrInsufficientFunds
		}
		ver.balances[m.MasterAddress] = avail - m.MaxTotalUNYX
		escrowed = m.MaxTotalUNYX
	}

	copiedMandate := *m
	copiedMandate.AllowedRecipients = sortedUniqueRecipients(m.AllowedRecipients)
	ver.mandates[m.MandateID] = &mandateState{
		mandate:      &copiedMandate,
		masterPub:    append([]byte(nil), masterPub...),
		agentPub:     append([]byte(nil), agentPub...),
		escrowedUNYX: escrowed,
		usedNonce:    make(map[uint64]struct{}),
	}
	return nil
}

// ApplyRevocation permanently revokes a mandate after verifying the master ML-DSA-65 signature,
// cancels any unsettled pending vouchers for the mandate, and refunds unspent escrow to the master account.
func (ver *Verifier) ApplyRevocation(rev *MandateRevocation) error {
	if rev == nil {
		return ErrInvalidRevokeSig
	}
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
	for rcpt, list := range ver.pending {
		filtered := list[:0]
		for _, v := range list {
			if v.MandateID != rev.MandateID {
				filtered = append(filtered, v)
			}
		}
		if len(filtered) == 0 {
			delete(ver.pending, rcpt)
		} else {
			ver.pending[rcpt] = filtered
		}
	}
	st.pendingUNYX = 0
	if ver.balanceChecker == nil && st.escrowedUNYX > 0 {
		refund := st.escrowedUNYX
		st.escrowedUNYX = 0
		if refund <= math.MaxInt64-ver.balances[st.mandate.MasterAddress] {
			ver.balances[st.mandate.MasterAddress] += refund
		}
	} else {
		st.escrowedUNYX = 0
	}
	st.reclaimed = true
	return nil
}

// ReclaimExpiredMandate refunds unspent escrow to the master account once currentBlock > ExpiryBlock.
func (ver *Verifier) ReclaimExpiredMandate(mandateID string) (int64, error) {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	st, ok := ver.mandates[mandateID]
	if !ok {
		return 0, ErrMandateNotFound
	}
	if ver.currentBlock <= st.mandate.ExpiryBlock {
		return 0, ErrMandateNotExpired
	}
	if st.reclaimed {
		return 0, nil
	}
	for rcpt, list := range ver.pending {
		filtered := list[:0]
		for _, v := range list {
			if v.MandateID != mandateID {
				filtered = append(filtered, v)
			}
		}
		if len(filtered) == 0 {
			delete(ver.pending, rcpt)
		} else {
			ver.pending[rcpt] = filtered
		}
	}
	st.pendingUNYX = 0
	refund := st.escrowedUNYX
	st.escrowedUNYX = 0
	st.reclaimed = true
	if ver.balanceChecker == nil && refund > 0 {
		ver.balances[st.mandate.MasterAddress] += refund
	}
	return refund, nil
}

// VerifyVoucher checks mandate guardrails, anti-replay nonce, and agent ML-DSA-65 signature,
// reserving the voucher's amount and queueing it for settlement via SettlePending on the same verifier.
func (ver *Verifier) VerifyVoucher(v *Voucher) error {
	if v == nil || v.AmountUNYX <= 0 {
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
	if v.AmountUNYX > st.remainingCapUNYX() {
		return ErrTotalCapExceeded
	}
	if v.AmountUNYX > st.escrowedUNYX-st.pendingUNYX {
		return ErrInsufficientFunds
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
	st.pendingUNYX += v.AmountUNYX
	cp := *v
	ver.pending[v.Recipient] = append(ver.pending[v.Recipient], &cp)
	return nil
}

// PendingVouchers returns defensive copies of verified, unsettled vouchers queued for recipient.
func (ver *Verifier) PendingVouchers(recipient string) []*Voucher {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	src := ver.pending[recipient]
	out := make([]*Voucher, len(src))
	for i, v := range src {
		cp := *v
		out[i] = &cp
	}
	return out
}

func computeSettlementSplit(recipient string, count int, gross int64, batchHash []byte) *SettlementSplit {
	totalFee := mulDivInt64(gross, ProtocolFeeBps, 10_000)
	provider := gross - totalFee
	validator := mulDivInt64(totalFee, 70, 100)
	burn := mulDivInt64(totalFee, 20, 100)
	treasury := totalFee - validator - burn // exact conservation: provider + validator + burn + treasury == gross
	return &SettlementSplit{
		BatchHash:      hex.EncodeToString(batchHash[:8]),
		VoucherCount:   count,
		Recipient:      recipient,
		GrossUNYX:      gross,
		ProviderUNYX:   provider,
		ValidatorUNYX:  validator,
		BurnUNYX:       burn,
		TreasuryUNYX:   treasury,
		RawSigBytes:    count * pqc.MLDSA65SignatureSize,
		NetCommitBytes: pqc.MLDSA65SignatureSize + 96,
	}
}

// SettlePending atomically settles all vouchers previously verified via VerifyVoucher / NewHTTP402Handler
// for the given recipient on this same Verifier, without triggering ErrNonceReplayed.
func (ver *Verifier) SettlePending(recipient string) (*SettlementSplit, error) {
	ver.mu.Lock()
	defer ver.mu.Unlock()
	list := ver.pending[recipient]
	if len(list) == 0 {
		return nil, ErrNoPendingVouchers
	}

	var gross int64
	h := sha3.New256()
	stagedEscrow := make(map[string]int64)
	for _, v := range list {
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
		if v.AmountUNYX > st.escrowedUNYX-stagedEscrow[v.MandateID] {
			return nil, ErrInsufficientFunds
		}
		if v.AmountUNYX > math.MaxInt64-gross {
			return nil, ErrAmountOverflow
		}
		stagedEscrow[v.MandateID] += v.AmountUNYX
		gross += v.AmountUNYX
		h.Write(v.signingBytes())
	}

	for _, v := range list {
		st := ver.mandates[v.MandateID]
		st.pendingUNYX -= v.AmountUNYX
		st.settledUNYX += v.AmountUNYX
		st.escrowedUNYX -= v.AmountUNYX
	}
	delete(ver.pending, recipient)

	return computeSettlementSplit(recipient, len(list), gross, h.Sum(nil)), nil
}

// SettleMicroBatch verifies a burst of vouchers to a single recipient atomically and compresses them
// into one net-delta settlement receipt with exact overflow-safe integer uNYX 70/20/10 fee conservation.
// If any voucher fails verification, no mandate nonce, spend, or escrow state is mutated.
func (ver *Verifier) SettleMicroBatch(vouchers []*Voucher) (*SettlementSplit, error) {
	if len(vouchers) == 0 {
		return nil, errors.New("x402: empty voucher batch")
	}
	if vouchers[0] == nil {
		return nil, errors.New("x402: nil voucher in batch")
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
		if v == nil {
			return nil, errors.New("x402: nil voucher in batch")
		}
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
		remaining := st.remainingCapUNYX() - stagedSpend[v.MandateID]
		if v.AmountUNYX > remaining {
			return nil, ErrTotalCapExceeded
		}
		if v.AmountUNYX > st.escrowedUNYX-st.pendingUNYX-stagedSpend[v.MandateID] {
			return nil, ErrInsufficientFunds
		}
		if v.AmountUNYX > math.MaxInt64-gross {
			return nil, ErrAmountOverflow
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
		op.st.settledUNYX += op.amount
		op.st.escrowedUNYX -= op.amount
	}

	return computeSettlementSplit(recipient, len(vouchers), gross, h.Sum(nil)), nil
}

// NewHTTP402Handler wraps a protected handler with native HTTP 402 (Payment Required) enforcement.
// Accepted vouchers are queued on ver for settlement via ver.SettlePending(recipient) and attached
// to the request context via VoucherFromContext.
func NewHTTP402Handler(ver *Verifier, recipient, resource string, priceUNYX int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawHeader := r.Header.Get("X-Payment-Voucher")
		if rawHeader == "" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Payment-Protocol", "nyxsynth-x402-v2")
			w.Header().Set("X-Payment-Scheme", "FIPS-204-ML-DSA-65")
			w.Header().Set("X-Payment-Recipient", recipient)
			w.Header().Set("X-Payment-Amount-uNYX", strconv.FormatInt(priceUNYX, 10))
			w.WriteHeader(http.StatusPaymentRequired)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":       "payment_required",
				"protocol":    "nyxsynth-x402-v2",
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
		cp := v
		ctx := context.WithValue(r.Context(), voucherCtxKey{}, &cp)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
