package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"

	"github.com/NyxSynth/nyxsynth-pqc-x402-bench/pqc"
	"github.com/NyxSynth/nyxsynth-pqc-x402-bench/x402"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8402", "HTTP listen address")
	flag.Parse()

	master, err := pqc.GenerateMLDSA65()
	if err != nil {
		log.Fatal(err)
	}
	agent, err := pqc.GenerateMLDSA65()
	if err != nil {
		log.Fatal(err)
	}

	ver := x402.NewVerifier(100_000)
	if err := ver.FundAccount(master.Address, 100*x402.UNYXPerNYX); err != nil {
		log.Fatal(err)
	}
	mandate, err := x402.IssueMandate(
		master,
		agent,
		50*x402.UNYXPerNYX,
		5*x402.UNYXPerNYX,
		[]string{"mcp-x402-wasm-prover"},
		105_000,
	)
	if err != nil {
		log.Fatal(err)
	}
	if err := ver.RegisterMandate(mandate); err != nil {
		log.Fatal(err)
	}

	sampleVoucher, err := x402.SignVoucher(agent, mandate.MandateID, "mcp-x402-wasm-prover", "/v1/prove", 50_000, 1)
	if err != nil {
		log.Fatal(err)
	}
	rawVoucher, _ := json.Marshal(sampleVoucher)
	b64Voucher := base64.StdEncoding.EncodeToString(rawVoucher)

	mux := http.NewServeMux()
	mux.Handle("/v1/prove", x402.NewHTTP402Handler(
		ver,
		"mcp-x402-wasm-prover",
		"/v1/prove",
		50_000,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":         true,
				"mandate_id": mandate.MandateID,
				"scheme":     "FIPS-204-ML-DSA-65",
				"oracle":     "float-free-wasm-1.0",
			})
		}),
	))

	fmt.Printf("NyxSynth HTTP 402 (ML-DSA-65) Demo Server listening on http://%s\n", *addr)
	fmt.Printf("1) Trigger HTTP 402 Payment Required:\n   curl -i -X POST http://%s/v1/prove\n\n", *addr)
	fmt.Printf("2) Unlock HTTP 200 OK with a signed FIPS 204 ML-DSA-65 voucher (one-time nonce=1):\n   curl -i -X POST http://%s/v1/prove -H \"X-Payment-Voucher: %s\"\n\n", *addr, b64Voucher)
	fmt.Printf("3) Replay the same curl command to verify anti-replay protection (HTTP 403).\n")

	log.Fatal(http.ListenAndServe(*addr, mux))
}
