// Command testnet queries the live NyxSynth (NYX) public 4-validator testnet
// (explorer.nyxsynth.com & platform.nyxsynth.com) using only the Go standard
// library and optionally requests a live 25 NYX testnet faucet drip to a fresh
// post-quantum bcp1... wallet.
//
// Usage:
//
//	go run ./cmd/testnet
//	go run ./cmd/testnet -faucet
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"
)

const (
	defaultExplorerURL = "https://explorer.nyxsynth.com"
	defaultPlatformURL = "https://platform.nyxsynth.com"
)

type explorerOverview struct {
	State struct {
		Status      string  `json:"status"`
		Height      int64   `json:"height"`
		Regime      string  `json:"regime"`
		KuramotoR   float64 `json:"kuramoto_r"`
		TotalSupply float64 `json:"total_supply"`
	} `json:"state"`
	DHT struct {
		KnownPeers    int    `json:"known_peers"`
		ActiveBuckets int    `json:"active_buckets"`
		LocalDHTKey   string `json:"local_dht_key"`
	} `json:"dht"`
	Faucet struct {
		Enabled         bool    `json:"enabled"`
		DripAmountNYX   float64 `json:"drip_amount_nyx"`
		TotalDrips      int     `json:"total_drips"`
		TotalNYXDripped float64 `json:"total_nyx_dripped"`
	} `json:"faucet"`
	Blocks []struct {
		Height     int64  `json:"height"`
		BlockHash  string `json:"block_hash"`
		ProposerID string `json:"proposer_id"`
		TxCount    int    `json:"tx_count"`
		Regime     string `json:"regime"`
	} `json:"blocks"`
	Txs []struct {
		TxID        string `json:"tx_id"`
		TxType      string `json:"tx_type"`
		BlockHeight int64  `json:"block_height"`
	} `json:"txs"`
}

func main() {
	explorerURL := flag.String("explorer", defaultExplorerURL, "NyxSynth public explorer base URL")
	platformURL := flag.String("platform", defaultPlatformURL, "NyxSynth public platform base URL")
	doFaucet := flag.Bool("faucet", false, "Generate a fresh bcp1... PQ wallet and request a live 25 NYX testnet faucet drip")
	flag.Parse()

	client := &http.Client{Timeout: 12 * time.Second}

	fmt.Println("NyxSynth (NYX) — Live Public Testnet Verification (Go 1.27 stdlib)")
	fmt.Println("==================================================================")

	// 1. Fetch live explorer overview
	var ov explorerOverview
	if err := getJSON(client, *explorerURL+"/api/overview", &ov); err != nil {
		fmt.Fprintf(os.Stderr, "error querying %s/api/overview: %v\n", *explorerURL, err)
		os.Exit(1)
	}

	fmt.Printf("Explorer URL   : %s\n", *explorerURL)
	fmt.Printf("Cluster Status : %s\n", ov.State.Status)
	fmt.Printf("Block Height   : #%d\n", ov.State.Height)
	fmt.Printf("Consensus      : %s (Kuramoto R=%.4f)\n", ov.State.Regime, ov.State.KuramotoR)
	fmt.Printf("Testnet Supply : %.1f NYX (MainnetLaunchGate holds 1B NYX mainnet pending audits)\n", ov.State.TotalSupply)
	fmt.Printf("Kademlia DHT   : %d signed PQ peers (%d active XOR buckets)\n", ov.DHT.KnownPeers, ov.DHT.ActiveBuckets)
	fmt.Printf("Indexed Data   : %d recent blocks | %d recent transactions | %d faucet drips (%.1f NYX)\n",
		len(ov.Blocks), len(ov.Txs), ov.Faucet.TotalDrips, ov.Faucet.TotalNYXDripped)

	if len(ov.Blocks) > 0 {
		b := ov.Blocks[0]
		hashPreview := b.BlockHash
		if len(hashPreview) > 16 {
			hashPreview = hashPreview[:16]
		}
		fmt.Printf("Latest Block   : #%d | proposer=%s | hash=%s... | txs=%d\n",
			b.Height, b.ProposerID, hashPreview, b.TxCount)
	}

	// 2. Check platform OpenAPI health
	resp, err := client.Get(*platformURL + "/api/openapi.json")
	if err == nil {
		defer resp.Body.Close()
		fmt.Printf("Platform API   : %s/api/openapi.json -> HTTP %d\n", *platformURL, resp.StatusCode)
	}

	if !*doFaucet {
		fmt.Println("\nTip: Run `go run ./cmd/testnet -faucet` to generate a fresh bcp1... PQ wallet and drip 25 testnet NYX live.")
		return
	}

	// 3. Optional live faucet drip
	fmt.Println("\nRequesting fresh ML-DSA-65 (bcp1...) wallet & 25 NYX live faucet drip...")
	csrf, err := fetchCSRF(client, *explorerURL+"/")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error fetching CSRF token: %v\n", err)
		os.Exit(1)
	}

	var wallet struct {
		Address   string `json:"address"`
		SigScheme string `json:"sig_scheme"`
	}
	if err := postJSON(client, *explorerURL+"/api/wallet/generate", *explorerURL, csrf, map[string]any{}, &wallet); err != nil {
		fmt.Fprintf(os.Stderr, "error generating PQ wallet: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Generated PQ Wallet : %s (%s)\n", wallet.Address, wallet.SigScheme)

	var drip struct {
		Accepted  bool    `json:"accepted"`
		Recipient string  `json:"recipient"`
		AmountNYX float64 `json:"amount_nyx"`
		TxID      string  `json:"tx_id"`
		Error     string  `json:"error"`
	}
	if err := postJSON(client, *explorerURL+"/api/faucet", *explorerURL, csrf, map[string]any{"address": wallet.Address}, &drip); err != nil {
		fmt.Fprintf(os.Stderr, "faucet request failed: %v\n", err)
		os.Exit(1)
	}
	if !drip.Accepted {
		fmt.Printf("Faucet Response     : rejected (%s)\n", drip.Error)
		return
	}
	fmt.Printf("Faucet Drip OK      : +%.1f NYX -> %s (tx_id=%s)\n", drip.AmountNYX, drip.Recipient, drip.TxID)
}

func getJSON(client *http.Client, url string, out any) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

var csrfRe = regexp.MustCompile(`NYX_CSRF\s*=\s*"([^"]+)"`)

func fetchCSRF(client *http.Client, url string) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	m := csrfRe.FindSubmatch(body)
	if len(m) < 2 {
		return "", fmt.Errorf("CSRF token not found in %s", url)
	}
	return string(m[1]), nil
}

func postJSON(client *http.Client, url, origin, csrf string, payload any, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	req.Header.Set("X-NYX-CSRF", csrf)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}
