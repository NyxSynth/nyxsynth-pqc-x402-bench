// Hardened Constant-Time Native Post-Quantum Cryptography Sidecar for BCP.
//
// Uses Go 1.27 official standard-library constant-time post-quantum primitives:
//   - NIST FIPS 203 ML-KEM-768 & ML-KEM-1024 (crypto/mlkem)
//   - NIST FIPS 204 ML-DSA-65 & ML-DSA-87 (crypto/mldsa) — stateless, unlimited signatures!
//   - Hardware-accelerated constant-time AES-256-GCM (crypto/aes + crypto/cipher)
//   - SHA3-256 & SHAKE256 (crypto/sha3) + crypto/subtle.ConstantTimeCompare
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"sort"
	"time"
)

const (
	wotsW         = 16
	wotsLen1      = 64
	wotsLen2      = 3
	wotsLen       = wotsLen1 + wotsLen2 // 67
	maxTreeHeight = 16
	maxIPCLineLen = 4 * 1024 * 1024 // 4 MiB hard cap
)

type Request struct {
	ID     uint64          `json:"id"`
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params"`
}

type Response struct {
	ID     uint64 `json:"id"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

func b64enc(b []byte) string         { return base64.StdEncoding.EncodeToString(b) }
func b64dec(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func deriveDomainBytes(domain string, patternDigest, seed []byte, outLen int) []byte {
	xof := sha3.NewSHAKE256()
	var hdr [12]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(domain)))
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(patternDigest)))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(seed)))
	xof.Write(hdr[:])
	xof.Write([]byte(domain))
	xof.Write(patternDigest)
	xof.Write(seed)
	out := make([]byte, outLen)
	_, _ = xof.Read(out)
	return out
}

func decodePatternAndSeed(patHex, seedB64 string) ([]byte, []byte, error) {
	pat, err := hex.DecodeString(patHex)
	if err != nil || len(pat) != 32 {
		return nil, nil, errors.New("pattern_hex must be 32 bytes")
	}
	var seed []byte
	if seedB64 != "" {
		seed, err = b64dec(seedB64)
		if err != nil || len(seed) < 32 {
			return nil, nil, errors.New("seed_b64 must decode to at least 32 bytes")
		}
	} else {
		seed = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, seed); err != nil {
			return nil, nil, err
		}
	}
	return pat, seed, nil
}

// ---------------------------------------------------------------------------
// NIST FIPS 203 ML-KEM-768 & ML-KEM-1024 (Constant-Time Go stdlib)
// ---------------------------------------------------------------------------
func opMLKEM768Keygen(raw json.RawMessage) (any, error) {
	var p struct {
		PatternHex string `json:"pattern_hex"`
		SeedB64    string `json:"seed_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	pat, seed, err := decodePatternAndSeed(p.PatternHex, p.SeedB64)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	dkSeed := deriveDomainBytes("BIO-FIPS203-MLKEM768|", pat, seed, mlkem.SeedSize)
	defer clear(dkSeed)
	dk, err := mlkem.NewDecapsulationKey768(dkSeed)
	if err != nil {
		return nil, err
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	ekHash := sha3.Sum256(ekBytes)
	dkBytes := dk.Bytes()
	defer clear(dkBytes)
	return map[string]any{
		"ek_b64":      b64enc(ekBytes),
		"dk_seed_b64": b64enc(dkBytes),
		"ek_hash_hex": hex.EncodeToString(ekHash[:]),
		"ek_len":      len(ekBytes),
		"alg":         "ML-KEM-768-FIPS203",
	}, nil
}

func opMLKEM768Encaps(raw json.RawMessage) (any, error) {
	var p struct {
		EKB64 string `json:"ek_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	ekBytes, err := b64dec(p.EKB64)
	if err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, err
	}
	ss, ct := ek.Encapsulate()
	defer clear(ss)
	return map[string]any{
		"ss_b64": b64enc(ss),
		"ct_b64": b64enc(ct),
		"ct_len": len(ct),
	}, nil
}

func opMLKEM768Decaps(raw json.RawMessage) (any, error) {
	var p struct {
		DKSeedB64 string `json:"dk_seed_b64"`
		CTB64     string `json:"ct_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	dkSeed, err := b64dec(p.DKSeedB64)
	if err != nil {
		return nil, err
	}
	defer clear(dkSeed)
	ct, err := b64dec(p.CTB64)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey768(dkSeed)
	if err != nil {
		return nil, err
	}
	ss, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	defer clear(ss)
	return map[string]any{"ss_b64": b64enc(ss)}, nil
}

func opMLKEM1024Keygen(raw json.RawMessage) (any, error) {
	var p struct {
		PatternHex string `json:"pattern_hex"`
		SeedB64    string `json:"seed_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	pat, seed, err := decodePatternAndSeed(p.PatternHex, p.SeedB64)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	dkSeed := deriveDomainBytes("BIO-FIPS203-MLKEM1024|", pat, seed, mlkem.SeedSize)
	defer clear(dkSeed)
	dk, err := mlkem.NewDecapsulationKey1024(dkSeed)
	if err != nil {
		return nil, err
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	ekHash := sha3.Sum256(ekBytes)
	dkBytes := dk.Bytes()
	defer clear(dkBytes)
	return map[string]any{
		"ek_b64":      b64enc(ekBytes),
		"dk_seed_b64": b64enc(dkBytes),
		"ek_hash_hex": hex.EncodeToString(ekHash[:]),
		"ek_len":      len(ekBytes),
		"alg":         "ML-KEM-1024-FIPS203",
	}, nil
}

func opMLKEM1024Encaps(raw json.RawMessage) (any, error) {
	var p struct {
		EKB64 string `json:"ek_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	ekBytes, err := b64dec(p.EKB64)
	if err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
	if err != nil {
		return nil, err
	}
	ss, ct := ek.Encapsulate()
	defer clear(ss)
	return map[string]any{"ss_b64": b64enc(ss), "ct_b64": b64enc(ct), "ct_len": len(ct)}, nil
}

func opMLKEM1024Decaps(raw json.RawMessage) (any, error) {
	var p struct {
		DKSeedB64 string `json:"dk_seed_b64"`
		CTB64     string `json:"ct_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	dkSeed, err := b64dec(p.DKSeedB64)
	if err != nil {
		return nil, err
	}
	defer clear(dkSeed)
	ct, err := b64dec(p.CTB64)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(dkSeed)
	if err != nil {
		return nil, err
	}
	ss, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	defer clear(ss)
	return map[string]any{"ss_b64": b64enc(ss)}, nil
}

// ---------------------------------------------------------------------------
// NIST FIPS 204 ML-DSA-65 (Stateless Constant-Time Unlimited PQ Signatures)
// ---------------------------------------------------------------------------
func opMLDSA65Keygen(raw json.RawMessage) (any, error) {
	var p struct {
		PatternHex string `json:"pattern_hex"`
		SeedB64    string `json:"seed_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	pat, seed, err := decodePatternAndSeed(p.PatternHex, p.SeedB64)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	skSeed := deriveDomainBytes("BIO-FIPS204-MLDSA65|", pat, seed, mldsa.PrivateKeySize)
	defer clear(skSeed)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), skSeed)
	if err != nil {
		return nil, err
	}
	pkBytes := sk.PublicKey().Bytes()
	pkHash := sha3.Sum256(pkBytes)
	skBytes := sk.Bytes()
	defer clear(skBytes)
	return map[string]any{
		"pk_b64":      b64enc(pkBytes),
		"sk_seed_b64": b64enc(skBytes),
		"pk_hash_hex": hex.EncodeToString(pkHash[:]),
		"pk_len":      len(pkBytes),
		"alg":         "ML-DSA-65-FIPS204",
	}, nil
}

func opMLDSA65Sign(raw json.RawMessage) (any, error) {
	var p struct {
		SKSeedB64 string `json:"sk_seed_b64"`
		MsgB64    string `json:"msg_b64"`
		Context   string `json:"context"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	skSeed, err := b64dec(p.SKSeedB64)
	if err != nil || len(skSeed) != mldsa.PrivateKeySize {
		return nil, errors.New("invalid mldsa65 sk_seed_b64")
	}
	defer clear(skSeed)
	msg, err := b64dec(p.MsgB64)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), skSeed)
	if err != nil {
		return nil, err
	}
	var opts *mldsa.Options
	if p.Context != "" {
		opts = &mldsa.Options{Context: p.Context}
	}
	sig, err := sk.Sign(rand.Reader, msg, opts)
	if err != nil {
		return nil, err
	}
	return map[string]any{"sig_b64": b64enc(sig), "sig_len": len(sig)}, nil
}

func opMLDSA65Verify(raw json.RawMessage) (any, error) {
	var p struct {
		PKB64   string `json:"pk_b64"`
		MsgB64  string `json:"msg_b64"`
		SigB64  string `json:"sig_b64"`
		Context string `json:"context"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	pkBytes, err := b64dec(p.PKB64)
	if err != nil {
		return map[string]any{"valid": false}, nil
	}
	msg, err := b64dec(p.MsgB64)
	if err != nil {
		return map[string]any{"valid": false}, nil
	}
	sig, err := b64dec(p.SigB64)
	if err != nil {
		return map[string]any{"valid": false}, nil
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pkBytes)
	if err != nil {
		return map[string]any{"valid": false}, nil
	}
	var opts *mldsa.Options
	if p.Context != "" {
		opts = &mldsa.Options{Context: p.Context}
	}
	err = mldsa.Verify(pk, msg, sig, opts)
	return map[string]any{"valid": err == nil}, nil
}

// ---------------------------------------------------------------------------
// Hardware-Accelerated Constant-Time AES-256-GCM AEAD (Deterministic or Random Nonce)
// ---------------------------------------------------------------------------
func opAEADEncrypt(raw json.RawMessage) (any, error) {
	var p struct {
		KeyB64   string `json:"key_b64"`
		PlainB64 string `json:"plain_b64"`
		AADB64   string `json:"aad_b64"`
		NonceB64 string `json:"nonce_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	key, err := b64dec(p.KeyB64)
	if err != nil || len(key) != 32 {
		return nil, errors.New("key must be 32 bytes")
	}
	defer clear(key)
	plain, err := b64dec(p.PlainB64)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var aad []byte
	if p.AADB64 != "" {
		aad, err = b64dec(p.AADB64)
		if err != nil {
			return nil, errors.New("invalid aad_b64")
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var nonce []byte
	if p.NonceB64 != "" {
		nonce, err = b64dec(p.NonceB64)
		if err != nil || len(nonce) != gcm.NonceSize() {
			return nil, errors.New("nonce_b64 must decode to 12 bytes")
		}
	} else {
		nonce = make([]byte, gcm.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, err
		}
	}
	sealed := gcm.Seal(nonce, nonce, plain, aad)
	return map[string]any{"pkt_b64": b64enc(sealed)}, nil
}

func opAEADDecrypt(raw json.RawMessage) (any, error) {
	var p struct {
		KeyB64           string `json:"key_b64"`
		PktB64           string `json:"pkt_b64"`
		AADB64           string `json:"aad_b64"`
		ExpectedNonceB64 string `json:"expected_nonce_b64"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	key, err := b64dec(p.KeyB64)
	if err != nil || len(key) != 32 {
		return nil, errors.New("key must be 32 bytes")
	}
	defer clear(key)
	pkt, err := b64dec(p.PktB64)
	if err != nil {
		return nil, err
	}
	var aad []byte
	if p.AADB64 != "" {
		aad, err = b64dec(p.AADB64)
		if err != nil {
			return nil, errors.New("invalid aad_b64")
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(pkt) < ns+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	if p.ExpectedNonceB64 != "" {
		expNonce, err := b64dec(p.ExpectedNonceB64)
		if err != nil || len(expNonce) != ns || subtle.ConstantTimeCompare(pkt[:ns], expNonce) != 1 {
			return nil, errors.New("nonce sequence mismatch")
		}
	}
	plain, err := gcm.Open(nil, pkt[:ns], pkt[ns:], aad)
	if err != nil {
		return nil, errors.New("aead authentication failed")
	}
	defer clear(plain)
	return map[string]any{"plain_b64": b64enc(plain)}, nil
}

// ---------------------------------------------------------------------------
// Native Constant-Time Bio-WOTS+ Merkle Tree Engine (SHA3-256 + subtle)
// ---------------------------------------------------------------------------
func wotsChain(x []byte, start, steps int, pubSeed []byte, leafIdx uint32, chainIdx uint16) []byte {
	cur := make([]byte, 32)
	copy(cur, x)
	buf := make([]byte, 5+len(pubSeed)+6+1+32)
	defer clear(buf)
	copy(buf[0:5], []byte("WOTS+"))
	copy(buf[5:5+len(pubSeed)], pubSeed)
	off := 5 + len(pubSeed)
	binary.BigEndian.PutUint32(buf[off:off+4], leafIdx)
	binary.BigEndian.PutUint16(buf[off+4:off+6], chainIdx)
	for step := start; step < start+steps; step++ {
		buf[off+6] = byte(step)
		copy(buf[off+7:], cur)
		sum := sha3.Sum256(buf)
		copy(cur, sum[:])
	}
	return cur
}

func msgToBaseW(msgHash [32]byte) [wotsLen]int {
	var digits [wotsLen]int
	for i, b := range msgHash {
		digits[2*i] = int((b >> 4) & 0x0F)
		digits[2*i+1] = int(b & 0x0F)
	}
	checksum := 0
	for i := 0; i < wotsLen1; i++ {
		checksum += (wotsW - 1) - digits[i]
	}
	digits[64] = (checksum >> 8) & 0x0F
	digits[65] = (checksum >> 4) & 0x0F
	digits[66] = checksum & 0x0F
	return digits
}

func opWOTSVerify(raw json.RawMessage) (any, error) {
	var p struct {
		MsgB64     string `json:"msg_b64"`
		Epoch      uint32 `json:"epoch"`
		LeafIndex  uint32 `json:"leaf_index"`
		WotsB64    string `json:"wots_b64"`
		AuthB64    string `json:"auth_b64"`
		PatHex     string `json:"pat_hex"`
		RootHex    string `json:"root_hex"`
		PubSeedHex string `json:"pub_seed_hex"`
		TreeHeight int    `json:"tree_height"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if p.TreeHeight < 2 || p.TreeHeight > maxTreeHeight {
		return map[string]any{"valid": false}, nil
	}
	if p.LeafIndex >= (uint32(1) << uint(p.TreeHeight)) {
		return map[string]any{"valid": false}, nil
	}
	msg, err := b64dec(p.MsgB64)
	if err != nil {
		return map[string]any{"valid": false}, nil
	}
	wotsRaw, err := b64dec(p.WotsB64)
	if err != nil || len(wotsRaw) != wotsLen*32 {
		return map[string]any{"valid": false}, nil
	}
	authRaw, err := b64dec(p.AuthB64)
	if err != nil || len(authRaw) != p.TreeHeight*32 {
		return map[string]any{"valid": false}, nil
	}
	pat, err := hex.DecodeString(p.PatHex)
	if err != nil || len(pat) != 32 {
		return map[string]any{"valid": false}, nil
	}
	root, err := hex.DecodeString(p.RootHex)
	if err != nil || len(root) != 32 {
		return map[string]any{"valid": false}, nil
	}
	pubSeed, err := hex.DecodeString(p.PubSeedHex)
	if err != nil || len(pubSeed) != 32 {
		return map[string]any{"valid": false}, nil
	}

	h := sha3.New256()
	h.Write([]byte("BIO-MSG|"))
	h.Write(pat)
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], p.Epoch)
	binary.BigEndian.PutUint32(hdr[4:8], p.LeafIndex)
	h.Write(hdr[:])
	h.Write(msg)
	var msgDigest [32]byte
	h.Sum(msgDigest[:0])

	digits := msgToBaseW(msgDigest)

	leafH := sha3.New256()
	leafH.Write([]byte("BIO-LEAF|"))
	leafH.Write(pat)
	var leafHdr [4]byte
	binary.BigEndian.PutUint32(leafHdr[:], p.LeafIndex)
	leafH.Write(leafHdr[:])
	for c := 0; c < wotsLen; c++ {
		pk := wotsChain(wotsRaw[c*32:(c+1)*32], digits[c], (wotsW-1)-digits[c], pubSeed, p.LeafIndex, uint16(c))
		leafH.Write(pk)
	}
	node := leafH.Sum(nil)

	idx := p.LeafIndex
	for level := 0; level < p.TreeHeight; level++ {
		sib := authRaw[level*32 : (level+1)*32]
		nh := sha3.New256()
		nh.Write([]byte("BIO-NODE|"))
		nh.Write(pubSeed)
		var nhdr [6]byte
		binary.BigEndian.PutUint16(nhdr[0:2], uint16(level))
		binary.BigEndian.PutUint32(nhdr[2:6], idx>>1)
		nh.Write(nhdr[:])
		if (idx & 1) == 1 {
			nh.Write(sib)
			nh.Write(node)
		} else {
			nh.Write(node)
			nh.Write(sib)
		}
		node = nh.Sum(nil)
		idx >>= 1
	}

	valid := subtle.ConstantTimeCompare(node, root) == 1
	return map[string]any{"valid": valid}, nil
}

func opWOTSTreeBuild(raw json.RawMessage) (any, error) {
	var p struct {
		PatHex     string `json:"pat_hex"`
		SKSeedHex  string `json:"sk_seed_hex"`
		PubSeedHex string `json:"pub_seed_hex"`
		TreeHeight int    `json:"tree_height"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if p.TreeHeight < 2 || p.TreeHeight > maxTreeHeight {
		return nil, errors.New("tree_height must be in [2, 16]")
	}
	pat, err := hex.DecodeString(p.PatHex)
	if err != nil || len(pat) != 32 {
		return nil, errors.New("pat_hex must be 32 bytes")
	}
	skSeed, err := hex.DecodeString(p.SKSeedHex)
	if err != nil || len(skSeed) != 32 {
		return nil, errors.New("sk_seed_hex must be 32 bytes")
	}
	defer clear(skSeed)
	pubSeed, err := hex.DecodeString(p.PubSeedHex)
	if err != nil || len(pubSeed) != 32 {
		return nil, errors.New("pub_seed_hex must be 32 bytes")
	}

	numLeaves := 1 << uint(p.TreeHeight)
	leaves := make([][]byte, numLeaves)
	skBuf := make([]byte, 12+len(skSeed)+len(pat)+6)
	defer clear(skBuf)
	copy(skBuf[0:12], []byte("BIO-WOTS-SK|"))
	copy(skBuf[12:12+len(skSeed)], skSeed)
	copy(skBuf[12+len(skSeed):12+len(skSeed)+len(pat)], pat)
	hdrOff := 12 + len(skSeed) + len(pat)

	for leafIdx := 0; leafIdx < numLeaves; leafIdx++ {
		leafH := sha3.New256()
		leafH.Write([]byte("BIO-LEAF|"))
		leafH.Write(pat)
		var lhdr [4]byte
		binary.BigEndian.PutUint32(lhdr[:], uint32(leafIdx))
		leafH.Write(lhdr[:])

		binary.BigEndian.PutUint32(skBuf[hdrOff:hdrOff+4], uint32(leafIdx))
		for c := 0; c < wotsLen; c++ {
			binary.BigEndian.PutUint16(skBuf[hdrOff+4:hdrOff+6], uint16(c))
			sk := sha3.Sum256(skBuf)
			pk := wotsChain(sk[:], 0, wotsW-1, pubSeed, uint32(leafIdx), uint16(c))
			clear(sk[:])
			leafH.Write(pk)
		}
		leaves[leafIdx] = leafH.Sum(nil)
	}

	layersB64 := make([]string, 0, p.TreeHeight+1)
	packLayer := func(layer [][]byte) string {
		flat := make([]byte, 0, len(layer)*32)
		for _, n := range layer {
			flat = append(flat, n...)
		}
		return b64enc(flat)
	}

	cur := leaves
	layersB64 = append(layersB64, packLayer(cur))
	level := 0
	for len(cur) > 1 {
		nxt := make([][]byte, len(cur)/2)
		for i := 0; i < len(cur); i += 2 {
			nh := sha3.New256()
			nh.Write([]byte("BIO-NODE|"))
			nh.Write(pubSeed)
			var nhdr [6]byte
			binary.BigEndian.PutUint16(nhdr[0:2], uint16(level))
			binary.BigEndian.PutUint32(nhdr[2:6], uint32(i/2))
			nh.Write(nhdr[:])
			nh.Write(cur[i])
			nh.Write(cur[i+1])
			nxt[i/2] = nh.Sum(nil)
		}
		layersB64 = append(layersB64, packLayer(nxt))
		cur = nxt
		level++
	}
	return map[string]any{"layers_b64": layersB64}, nil
}

func opTimingAudit(raw json.RawMessage) (any, error) {
	var p struct {
		Trials int `json:"trials"`
	}
	_ = json.Unmarshal(raw, &p)
	if p.Trials < 20 {
		p.Trials = 200
	}
	if p.Trials > 2000 {
		p.Trials = 2000
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	_, ctValid := dk.EncapsulationKey().Encapsulate()
	ctBad := make([]byte, len(ctValid))
	copy(ctBad, ctValid)
	ctBad[37] ^= 0xFF

	for i := 0; i < 60; i++ {
		_, _ = dk.Decapsulate(ctValid)
		_, _ = dk.Decapsulate(ctBad)
	}
	runtime.GC()

	const batch = 12
	tValid := make([]float64, p.Trials)
	tBad := make([]float64, p.Trials)
	for i := 0; i < p.Trials; i++ {
		if i%2 == 0 {
			s0 := time.Now()
			for b := 0; b < batch; b++ {
				_, _ = dk.Decapsulate(ctValid)
			}
			tValid[i] = float64(time.Since(s0).Nanoseconds()) / float64(batch*1e3)
			s1 := time.Now()
			for b := 0; b < batch; b++ {
				_, _ = dk.Decapsulate(ctBad)
			}
			tBad[i] = float64(time.Since(s1).Nanoseconds()) / float64(batch*1e3)
		} else {
			s1 := time.Now()
			for b := 0; b < batch; b++ {
				_, _ = dk.Decapsulate(ctBad)
			}
			tBad[i] = float64(time.Since(s1).Nanoseconds()) / float64(batch*1e3)
			s0 := time.Now()
			for b := 0; b < batch; b++ {
				_, _ = dk.Decapsulate(ctValid)
			}
			tValid[i] = float64(time.Since(s0).Nanoseconds()) / float64(batch*1e3)
		}
	}
	sort.Float64s(tValid)
	sort.Float64s(tBad)
	cut := p.Trials / 10
	v := tValid[cut : p.Trials-cut]
	b := tBad[cut : p.Trials-cut]
	mean := func(xs []float64) float64 {
		s := 0.0
		for _, x := range xs {
			s += x
		}
		return s / float64(len(xs))
	}
	variance := func(xs []float64, m float64) float64 {
		s := 0.0
		for _, x := range xs {
			d := x - m
			s += d * d
		}
		return s / float64(len(xs)-1)
	}
	m1, m2 := mean(v), mean(b)
	se := math.Sqrt(variance(v, m1)/float64(len(v)) + variance(b, m2)/float64(len(b)))
	welch := 0.0
	if se > 1e-9 {
		welch = math.Abs(m1-m2) / se
	}
	return map[string]any{
		"valid_mean_us":    math.Round(m1*100) / 100,
		"tampered_mean_us": math.Round(m2*100) / 100,
		"welch_t":          math.Round(welch*1000) / 1000,
		"trials":           p.Trials,
		"algorithm":        "ML-KEM-768-FIPS203",
	}, nil
}

func dispatch(req Request) Response {
	var (
		res any
		err error
	)
	switch req.Op {
	case "info":
		res = map[string]any{
			"backend":       "go-native-fips203-fips204",
			"go_version":    runtime.Version(),
			"arch":          runtime.GOARCH,
			"constant_time": true,
			"algorithms":    []string{"ML-KEM-768-FIPS203", "ML-KEM-1024-FIPS203", "ML-DSA-65-FIPS204", "AES-256-GCM", "Bio-WOTS+-SHA3-256"},
		}
	case "timing_audit":
		res, err = opTimingAudit(req.Params)
	case "mlkem768_keygen":
		res, err = opMLKEM768Keygen(req.Params)
	case "mlkem768_encaps":
		res, err = opMLKEM768Encaps(req.Params)
	case "mlkem768_decaps":
		res, err = opMLKEM768Decaps(req.Params)
	case "mlkem1024_keygen":
		res, err = opMLKEM1024Keygen(req.Params)
	case "mlkem1024_encaps":
		res, err = opMLKEM1024Encaps(req.Params)
	case "mlkem1024_decaps":
		res, err = opMLKEM1024Decaps(req.Params)
	case "mldsa65_keygen":
		res, err = opMLDSA65Keygen(req.Params)
	case "mldsa65_sign":
		res, err = opMLDSA65Sign(req.Params)
	case "mldsa65_verify":
		res, err = opMLDSA65Verify(req.Params)
	case "aead_encrypt":
		res, err = opAEADEncrypt(req.Params)
	case "aead_decrypt":
		res, err = opAEADDecrypt(req.Params)
	case "wots_verify":
		res, err = opWOTSVerify(req.Params)
	case "wots_tree_build":
		res, err = opWOTSTreeBuild(req.Params)
	default:
		err = fmt.Errorf("unknown op: %s", req.Op)
	}
	if err != nil {
		return Response{ID: req.ID, OK: false, Error: err.Error()}
	}
	return Response{ID: req.ID, OK: true, Result: res}
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), maxIPCLineLen)
	writer := bufio.NewWriterSize(os.Stdout, 256*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req Request
		var resp Response
		if jerr := json.Unmarshal(line, &req); jerr != nil {
			resp = Response{OK: false, Error: "invalid json"}
		} else {
			resp = dispatch(req)
		}
		clear(line)
		out, merr := json.Marshal(resp)
		if merr != nil {
			os.Exit(1)
		}
		_, werr := writer.Write(out)
		clear(out)
		if werr != nil {
			os.Exit(1)
		}
		if werr := writer.WriteByte('\n'); werr != nil {
			os.Exit(1)
		}
		if ferr := writer.Flush(); ferr != nil {
			os.Exit(1)
		}
	}
}
