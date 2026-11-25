package pqc

import (
	"bytes"
	"crypto/sha3"
	"testing"
)

func TestMLDSA65SignVerify(t *testing.T) {
	kp, err := GenerateMLDSA65()
	if err != nil {
		t.Fatalf("GenerateMLDSA65 failed: %v", err)
	}
	pub := kp.Public.Bytes()
	if len(pub) != MLDSA65PublicKeySize {
		t.Fatalf("public key size = %d, want %d", len(pub), MLDSA65PublicKeySize)
	}

	msg := []byte("NYX-X402-POST-QUANTUM-SETTLEMENT-PROOF-V1")
	sig, err := SignMLDSA65(kp.Private, msg)
	if err != nil {
		t.Fatalf("SignMLDSA65 failed: %v", err)
	}
	if len(sig) != MLDSA65SignatureSize {
		t.Fatalf("signature size = %d, want %d", len(sig), MLDSA65SignatureSize)
	}
	if err := VerifyMLDSA65(pub, msg, sig); err != nil {
		t.Fatalf("VerifyMLDSA65 rejected valid signature: %v", err)
	}

	tampered := append([]byte(nil), msg...)
	tampered[0] ^= 0xff
	if err := VerifyMLDSA65(pub, tampered, sig); err == nil {
		t.Fatal("VerifyMLDSA65 accepted tampered message")
	}
}

func TestMLKEM768RoundTrip(t *testing.T) {
	res, err := MLKEM768RoundTrip()
	if err != nil {
		t.Fatalf("MLKEM768RoundTrip failed: %v", err)
	}
	if len(res.EncapsulationKey) != MLKEM768EncapKeySize {
		t.Fatalf("ek size = %d, want %d", len(res.EncapsulationKey), MLKEM768EncapKeySize)
	}
	if len(res.Ciphertext) != MLKEM768CiphertextSize {
		t.Fatalf("ct size = %d, want %d", len(res.Ciphertext), MLKEM768CiphertextSize)
	}
	if len(res.SharedSecret) != 32 {
		t.Fatalf("shared secret size = %d, want 32", len(res.SharedSecret))
	}
}

func TestGCM2KeyCommitment(t *testing.T) {
	key := sha3.Sum256([]byte("nyx-gcm2-test-key"))
	wrongKey := sha3.Sum256([]byte("nyx-gcm2-wrong-key"))
	aad := []byte("BCP-P2P-HEADER-V1")
	pt := []byte("post-quantum AI agent settlement payload")

	sealed, err := SealGCM2(key[:], pt, aad)
	if err != nil {
		t.Fatalf("SealGCM2 failed: %v", err)
	}
	got, err := OpenGCM2(key[:], sealed, aad)
	if err != nil {
		t.Fatalf("OpenGCM2 failed: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, pt)
	}
	if _, err := OpenGCM2(wrongKey[:], sealed, aad); err == nil {
		t.Fatal("OpenGCM2 accepted wrong key")
	}
	if _, err := OpenGCM2(key[:], sealed, []byte("WRONG-AAD")); err == nil {
		t.Fatal("OpenGCM2 accepted wrong AAD")
	}
}

func BenchmarkMLDSA65Keygen(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := GenerateMLDSA65(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSA65Sign(b *testing.B) {
	kp, err := GenerateMLDSA65()
	if err != nil {
		b.Fatal(err)
	}
	msg := bytes.Repeat([]byte("NYX-X402-VOUCHER"), 12)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := SignMLDSA65(kp.Private, msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSA65Verify(b *testing.B) {
	kp, err := GenerateMLDSA65()
	if err != nil {
		b.Fatal(err)
	}
	pub := kp.Public.Bytes()
	msg := bytes.Repeat([]byte("NYX-X402-VOUCHER"), 12)
	sig, err := SignMLDSA65(kp.Private, msg)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := VerifyMLDSA65(pub, msg, sig); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLKEM768RoundTrip(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := MLKEM768RoundTrip(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGCM2SealOpen(b *testing.B) {
	key := sha3.Sum256([]byte("nyx-gcm2-bench-key"))
	aad := []byte("BCP-P2P-V4-HEADER")
	msg := bytes.Repeat([]byte("NYX-X402-PAYLOAD"), 12)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		sealed, err := SealGCM2(key[:], msg, aad)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := OpenGCM2(key[:], sealed, aad); err != nil {
			b.Fatal(err)
		}
	}
}
