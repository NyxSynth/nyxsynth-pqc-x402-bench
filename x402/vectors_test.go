package x402

import (
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type frozenVectorFile struct {
	Version     string `json:"version"`
	MandateIDV2 struct {
		MasterPubHex        string   `json:"master_pub_hex"`
		AgentPubHex         string   `json:"agent_pub_hex"`
		MaxTotalUNYX        int64    `json:"max_total_unyx"`
		MaxPerTXUNYX        int64    `json:"max_per_tx_unyx"`
		AllowlistUnsorted   []string `json:"allowlist_unsorted"`
		ExpiryBlock         uint64   `json:"expiry_block"`
		ExpectedPreimageHex string   `json:"expected_preimage_hex"`
		ExpectedMandateID   string   `json:"expected_mandate_id"`
	} `json:"mandate_id_v2"`
	VoucherV2 struct {
		MandateID               string `json:"mandate_id"`
		Recipient               string `json:"recipient"`
		Resource                string `json:"resource"`
		AmountUNYX              int64  `json:"amount_unyx"`
		Nonce                   uint64 `json:"nonce"`
		ExpectedSigningBytesHex string `json:"expected_signing_bytes_hex"`
		ExpectedSHA3256Hex      string `json:"expected_sha3_256_hex"`
	} `json:"voucher_v2"`
	DelimiterCollision struct {
		MandateID string `json:"mandate_id"`
		CaseA     struct {
			Recipient   string `json:"recipient"`
			Resource    string `json:"resource"`
			AmountUNYX  int64  `json:"amount_unyx"`
			Nonce       uint64 `json:"nonce"`
			ExpectedHex string `json:"expected_hex"`
		} `json:"case_a"`
		CaseB struct {
			Recipient   string `json:"recipient"`
			Resource    string `json:"resource"`
			AmountUNYX  int64  `json:"amount_unyx"`
			Nonce       uint64 `json:"nonce"`
			ExpectedHex string `json:"expected_hex"`
		} `json:"case_b"`
	} `json:"delimiter_collision_resistance"`
	RevocationV2 struct {
		MandateID               string `json:"mandate_id"`
		Reason                  string `json:"reason"`
		ExpectedSigningBytesHex string `json:"expected_signing_bytes_hex"`
		ExpectedSHA3256Hex      string `json:"expected_sha3_256_hex"`
	} `json:"revocation_v2"`
	FeeSplit []struct {
		GrossUNYX     int64 `json:"gross_unyx"`
		ProviderUNYX  int64 `json:"provider_unyx"`
		ValidatorUNYX int64 `json:"validator_70_unyx"`
		BurnUNYX      int64 `json:"burn_20_unyx"`
		TreasuryUNYX  int64 `json:"treasury_10_unyx"`
	} `json:"fee_split_70_20_10"`
	NanounitParsing struct {
		Valid []struct {
			Input             string `json:"input"`
			ExpectedNanounits int64  `json:"expected_nanounits"`
			ExpectedFormatted string `json:"expected_formatted"`
		} `json:"valid"`
		Invalid []string `json:"invalid"`
	} `json:"nanounit_parsing"`
}

func TestFrozenCrossLanguageVectorsV1(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "v1_cross_language_vectors.json"))
	if err != nil {
		t.Fatalf("failed to read frozen vectors: %v", err)
	}
	var vec frozenVectorFile
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("failed to parse frozen vectors: %v", err)
	}

	// 1. Canonical MandateID V2
	masterPub, _ := hex.DecodeString(vec.MandateIDV2.MasterPubHex)
	agentPub, _ := hex.DecodeString(vec.MandateIDV2.AgentPubHex)
	gotID := DeriveMandateID(
		masterPub,
		agentPub,
		vec.MandateIDV2.MaxTotalUNYX,
		vec.MandateIDV2.MaxPerTXUNYX,
		vec.MandateIDV2.AllowlistUnsorted,
		vec.MandateIDV2.ExpiryBlock,
	)
	if gotID != vec.MandateIDV2.ExpectedMandateID {
		t.Fatalf("MandateID drift: got %s, want %s", gotID, vec.MandateIDV2.ExpectedMandateID)
	}

	// 2. Canonical Voucher V2 signing bytes & SHA3-256
	v := &Voucher{
		MandateID:  vec.VoucherV2.MandateID,
		Recipient:  vec.VoucherV2.Recipient,
		Resource:   vec.VoucherV2.Resource,
		AmountUNYX: vec.VoucherV2.AmountUNYX,
		Nonce:      vec.VoucherV2.Nonce,
	}
	gotVoucherHex := hex.EncodeToString(v.signingBytes())
	if gotVoucherHex != vec.VoucherV2.ExpectedSigningBytesHex {
		t.Fatalf("Voucher signingBytes drift:\ngot:  %s\nwant: %s", gotVoucherHex, vec.VoucherV2.ExpectedSigningBytesHex)
	}
	vSum := sha3.Sum256(v.signingBytes())
	if hex.EncodeToString(vSum[:]) != vec.VoucherV2.ExpectedSHA3256Hex {
		t.Fatalf("Voucher SHA3-256 drift")
	}

	// 3. Delimiter-injection resistance (exact hex match + strict inequality)
	va := &Voucher{
		MandateID:  vec.DelimiterCollision.MandateID,
		Recipient:  vec.DelimiterCollision.CaseA.Recipient,
		Resource:   vec.DelimiterCollision.CaseA.Resource,
		AmountUNYX: vec.DelimiterCollision.CaseA.AmountUNYX,
		Nonce:      vec.DelimiterCollision.CaseA.Nonce,
	}
	vb := &Voucher{
		MandateID:  vec.DelimiterCollision.MandateID,
		Recipient:  vec.DelimiterCollision.CaseB.Recipient,
		Resource:   vec.DelimiterCollision.CaseB.Resource,
		AmountUNYX: vec.DelimiterCollision.CaseB.AmountUNYX,
		Nonce:      vec.DelimiterCollision.CaseB.Nonce,
	}
	hexA := hex.EncodeToString(va.signingBytes())
	hexB := hex.EncodeToString(vb.signingBytes())
	if hexA != vec.DelimiterCollision.CaseA.ExpectedHex || hexB != vec.DelimiterCollision.CaseB.ExpectedHex || hexA == hexB {
		t.Fatalf("delimiter collision resistance vector mismatch")
	}

	// 4. Canonical Revocation V2
	rev := &MandateRevocation{
		MandateID: vec.RevocationV2.MandateID,
		Reason:    vec.RevocationV2.Reason,
	}
	if hex.EncodeToString(rev.signingBytes()) != vec.RevocationV2.ExpectedSigningBytesHex {
		t.Fatalf("Revocation signingBytes drift")
	}
	rSum := sha3.Sum256(rev.signingBytes())
	if hex.EncodeToString(rSum[:]) != vec.RevocationV2.ExpectedSHA3256Hex {
		t.Fatalf("Revocation SHA3-256 drift")
	}

	// 5. Overflow-safe 128-bit 70/20/10 fee conservation
	for _, f := range vec.FeeSplit {
		sp := computeSettlementSplit("bcp1alpha", 1, f.GrossUNYX, make([]byte, 32))
		if sp.ProviderUNYX != f.ProviderUNYX || sp.ValidatorUNYX != f.ValidatorUNYX ||
			sp.BurnUNYX != f.BurnUNYX || sp.TreasuryUNYX != f.TreasuryUNYX {
			t.Fatalf("FeeSplit drift for gross=%d: got %+v, want %+v", f.GrossUNYX, sp, f)
		}
		if sp.ProviderUNYX+sp.ValidatorUNYX+sp.BurnUNYX+sp.TreasuryUNYX != f.GrossUNYX {
			t.Fatalf("Fee conservation violated for gross=%d", f.GrossUNYX)
		}
	}

	// 6. Nanounit decimal parsing
	for _, tc := range vec.NanounitParsing.Valid {
		got, err := ParseAmountToNanounits(tc.Input)
		if err != nil || got != tc.ExpectedNanounits {
			t.Fatalf("ParseAmountToNanounits(%q) = %d, %v; want %d", tc.Input, got, err, tc.ExpectedNanounits)
		}
		if f := FormatNanounits(got); f != tc.ExpectedFormatted {
			t.Fatalf("FormatNanounits(%d) = %q; want %q", got, f, tc.ExpectedFormatted)
		}
	}
	for _, bad := range vec.NanounitParsing.Invalid {
		if _, err := ParseAmountToNanounits(bad); err == nil {
			t.Fatalf("ParseAmountToNanounits(%q) unexpectedly succeeded", bad)
		}
	}
}
