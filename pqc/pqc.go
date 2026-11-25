// Package pqc provides a zero-dependency Go 1.27 standard-library demonstration
// of NIST FIPS 203 (ML-KEM-768), NIST FIPS 204 (ML-DSA-65), and Key-Committing
// AES-256-GCM (GCM2) primitives as benchmarked by NyxSynth (NYX).
package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
)

const (
	// MLDSA65PublicKeySize is the NIST FIPS 204 ML-DSA-65 public key byte length.
	MLDSA65PublicKeySize = 1952
	// MLDSA65SignatureSize is the NIST FIPS 204 ML-DSA-65 signature byte length.
	MLDSA65SignatureSize = 3309
	// MLKEM768EncapKeySize is the NIST FIPS 203 ML-KEM-768 encapsulation key length.
	MLKEM768EncapKeySize = 1184
	// MLKEM768CiphertextSize is the NIST FIPS 203 ML-KEM-768 ciphertext byte length.
	MLKEM768CiphertextSize = 1088

	gcm2NonceSize  = 12
	gcm2CommitSize = 32
)

var (
	// ErrInvalidSignature is returned when an ML-DSA-65 signature fails verification.
	ErrInvalidSignature = errors.New("pqc: invalid ML-DSA-65 signature")
	// ErrInvalidCiphertext is returned when a GCM2 ciphertext is malformed or fails key commitment.
	ErrInvalidCiphertext = errors.New("pqc: invalid or uncommitted GCM2 ciphertext")
)

// KeyPairMLDSA65 holds a constant-time Go 1.27 NIST FIPS 204 ML-DSA-65 key pair.
type KeyPairMLDSA65 struct {
	Private *mldsa.PrivateKey
	Public  *mldsa.PublicKey
	Address string
}

// GenerateMLDSA65 generates a fresh FIPS 204 ML-DSA-65 key pair and derives a bcp1 address.
func GenerateMLDSA65() (*KeyPairMLDSA65, error) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	pk := sk.PublicKey()
	return &KeyPairMLDSA65{
		Private: sk,
		Public:  pk,
		Address: DeriveAddress(pk.Bytes()),
	}, nil
}

// DeriveAddress derives a self-certifying bcp1... identifier from an ML-DSA-65 public key.
func DeriveAddress(pubKeyBytes []byte) string {
	h := sha3.Sum256(append([]byte("NYX-ADDR-V1:"), pubKeyBytes...))
	return "bcp1" + hex.EncodeToString(h[:20])
}

// SignMLDSA65 signs message using FIPS 204 ML-DSA-65.
func SignMLDSA65(sk *mldsa.PrivateKey, message []byte) ([]byte, error) {
	return sk.Sign(rand.Reader, message, nil)
}

// VerifyMLDSA65 verifies a FIPS 204 ML-DSA-65 signature against a raw public key encoding.
func VerifyMLDSA65(pubKeyBytes, message, signature []byte) error {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubKeyBytes)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pk, message, signature, nil); err != nil {
		return ErrInvalidSignature
	}
	return nil
}

// KEM768Result holds the outputs of an end-to-end NIST FIPS 203 ML-KEM-768 handshake.
type KEM768Result struct {
	EncapsulationKey []byte
	Ciphertext       []byte
	SharedSecret     []byte
}

// MLKEM768RoundTrip runs keygen -> encapsulate -> decapsulate and checks shared-secret equality.
func MLKEM768RoundTrip() (*KEM768Result, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ek := dk.EncapsulationKey()
	ssEnc, ct := ek.Encapsulate()
	ssDec, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(ssEnc, ssDec) != 1 {
		return nil, errors.New("pqc: ML-KEM-768 shared secret mismatch")
	}
	return &KEM768Result{
		EncapsulationKey: ek.Bytes(),
		Ciphertext:       ct,
		SharedSecret:     ssDec,
	}, nil
}

func deriveGCM2Subkeys(key, nonce, aad []byte) (encKey [32]byte, commitTag [32]byte) {
	ek := sha3.New256()
	ek.Write([]byte("NYX-GCM2-ENC-V1:"))
	ek.Write(key)
	ek.Write(nonce)
	copy(encKey[:], ek.Sum(nil))

	ct := sha3.New256()
	ct.Write([]byte("NYX-GCM2-COMMIT-V1:"))
	ct.Write(key)
	ct.Write(nonce)
	ct.Write(aad)
	copy(commitTag[:], ct.Sum(nil))
	return encKey, commitTag
}

// SealGCM2 encrypts plaintext using key-committing AES-256-GCM (nonce || commitTag || ciphertext).
func SealGCM2(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("pqc: GCM2 requires a 32-byte key")
	}
	nonce := make([]byte, gcm2NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	encKey, commitTag := deriveGCM2Subkeys(key, nonce, aad)
	block, err := aes.NewCipher(encKey[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 0, gcm2NonceSize+gcm2CommitSize+len(ct))
	out = append(out, nonce...)
	out = append(out, commitTag[:]...)
	out = append(out, ct...)
	return out, nil
}

// OpenGCM2 verifies the key-commitment tag in constant time before decrypting AES-256-GCM.
func OpenGCM2(key, sealed, aad []byte) ([]byte, error) {
	if len(key) != 32 || len(sealed) < gcm2NonceSize+gcm2CommitSize+16 {
		return nil, ErrInvalidCiphertext
	}
	nonce := sealed[:gcm2NonceSize]
	gotCommit := sealed[gcm2NonceSize : gcm2NonceSize+gcm2CommitSize]
	ct := sealed[gcm2NonceSize+gcm2CommitSize:]

	encKey, wantCommit := deriveGCM2Subkeys(key, nonce, aad)
	if subtle.ConstantTimeCompare(gotCommit, wantCommit[:]) != 1 {
		return nil, ErrInvalidCiphertext
	}
	block, err := aes.NewCipher(encKey[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return pt, nil
}
