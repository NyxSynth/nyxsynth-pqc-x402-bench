package main

import (
	"fmt"
	"log"
	"time"

	"github.com/NyxSynth/nyxsynth-pqc-x402-bench/pqc"
	"github.com/NyxSynth/nyxsynth-pqc-x402-bench/x402"
)

func main() {
	fmt.Println("NyxSynth (NYX) — Standalone Go 1.27 NIST FIPS 203/204 + HTTP 402 Proof Demo")
	fmt.Println("Zero third-party Go dependencies · Pure Go 1.27 stdlib (crypto/mldsa, crypto/mlkem)")
	fmt.Println("--------------------------------------------------------------------------------")

	t0 := time.Now()
	master, err := pqc.GenerateMLDSA65()
	if err != nil {
		log.Fatal(err)
	}
	agent, err := pqc.GenerateMLDSA65()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[1] Master ML-DSA-65 Vault : %s (%d B pk, generated in %v)\n",
		master.Address, len(master.Public.Bytes()), time.Since(t0).Round(time.Microsecond))
	fmt.Printf("    Delegated Agent Key    : %s\n", agent.Address)

	tKem := time.Now()
	const kemRuns = 50
	var kem *pqc.KEM768Result
	for range kemRuns {
		kem, err = pqc.MLKEM768RoundTrip()
		if err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("[2] ML-KEM-768 Round-Trip  : %d B ek / %d B ct / 32 B shared secret (%v avg over %d runs)\n",
		len(kem.EncapsulationKey), len(kem.Ciphertext), (time.Since(tKem) / kemRuns).Round(time.Microsecond), kemRuns)

	ver := x402.NewVerifier(100_000)
	if err := ver.FundAccount(master.Address, 100*x402.UNYXPerNYX); err != nil {
		log.Fatal(err)
	}
	mandate, err := x402.IssueMandate(
		master,
		agent,
		50*x402.UNYXPerNYX,
		5*x402.UNYXPerNYX,
		[]string{"provider-abyssal-compute-01", "mcp-x402-wasm-prover"},
		105_000,
	)
	if err != nil {
		log.Fatal(err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[3] Scoped Mandate Active  : id=%s | total_cap=50 NYX | per_tx=5 NYX\n", mandate.MandateID)

	tBatch := time.Now()
	batch := make([]*x402.Voucher, 5)
	for i := range batch {
		v, err := x402.SignVoucher(agent, mandate.MandateID, "provider-abyssal-compute-01", "/v1/inference", 210_000, uint64(i+1))
		if err != nil {
			log.Fatal(err)
		}
		batch[i] = v
	}
	split, err := ver.SettleMicroBatch(batch)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[4] 5x HTTP 402 MicroBatch : hash=%s | gross=1.05 NYX | raw=%d B -> net=%d B (%v)\n",
		split.BatchHash, split.RawSigBytes, split.NetCommitBytes, time.Since(tBatch).Round(time.Microsecond))
	fmt.Printf("    Exact uNYX 70/20/10    : provider=%d | validator=%d | burn=%d | treasury=%d\n",
		split.ProviderUNYX, split.ValidatorUNYX, split.BurnUNYX, split.TreasuryUNYX)

	rev, err := x402.SignRevocation(master, mandate.MandateID, "operator_emergency_kill_switch")
	if err != nil {
		log.Fatal(err)
	}
	if err := ver.ApplyRevocation(rev); err != nil {
		log.Fatal(err)
	}
	blocked, _ := x402.SignVoucher(agent, mandate.MandateID, "provider-abyssal-compute-01", "/v1/inference", 100_000, 99)
	err = ver.VerifyVoucher(blocked)
	fmt.Printf("[5] Master Kill-Switch     : mandate=%s revoked -> post-revoke spend result: %v\n",
		mandate.MandateID, err)
}
