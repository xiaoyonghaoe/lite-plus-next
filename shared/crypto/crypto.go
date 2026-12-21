package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"
)

const (
	MasterKeyLen    = 32
	envelopePrefix  = "v1:"
	gcmNonceSize    = 12
	base62Alphabet  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	hkdfStaticSalt  = "lite-plus-next:hkdf-salt:v2"
	hkdfInfoPrefix  = "lite-plus-next/v2/"
)

// Purpose identifies an HKDF-separated subkey domain.
type Purpose string

const (
	PurposeDBSecrets      Purpose = "db-secrets"
	PurposeSessionHMAC    Purpose = "session-hmac"
	PurposeTOTPSecret     Purpose = "totp-secret"
	PurposeUserCreds      Purpose = "user-creds"
	PurposeCFToken        Purpose = "cf-token"
	PurposeTGToken        Purpose = "tg-token"
	PurposeCertPrivKey    Purpose = "cert-privkey"
	PurposeBackup         Purpose = "backup"
	PurposeAPITokenHMAC   Purpose = "api-token-hmac"
	PurposeAgentTokenHMAC Purpose = "agent-token-hmac"
)

var validPurposes = map[Purpose]struct{}{
	PurposeDBSecrets:      {},
	PurposeSessionHMAC:    {},
	PurposeTOTPSecret:     {},
	PurposeUserCreds:      {},
	PurposeCFToken:        {},
	PurposeTGToken:        {},
	PurposeCertPrivKey:    {},
	PurposeBackup:         {},
	PurposeAPITokenHMAC:   {},
	PurposeAgentTokenHMAC: {},
}

// KeyRing manages HKDF-SHA256 subkey derivation, AES-256-GCM encryption, and HMAC token hashing
// from a single 32-byte master key. Zero legacy derivation formulas exist in this package.
type KeyRing struct {
	masterKey [MasterKeyLen]byte
}

// NewKeyRing constructs a KeyRing from a 32-byte master key.
func NewKeyRing(masterKey []byte) (*KeyRing, error) {
	if len(masterKey) != MasterKeyLen {
		return nil, fmt.Errorf("master key must be %d bytes, got %d", MasterKeyLen, len(masterKey))
	}
	kr := &KeyRing{}
	copy(kr.masterKey[:], masterKey)
	return kr, nil
}

// LoadOrGenerateMasterKey resolves the 32-byte master key from envHex if provided,
// otherwise reads filePath (hex-encoded or raw 32 bytes), or generates and writes
// a new hex-encoded 32-byte key with 0600 permissions if filePath does not exist.
func LoadOrGenerateMasterKey(filePath, envHex string) ([]byte, error) {
	if trimmed := strings.TrimSpace(envHex); trimmed != "" {
		return decodeMasterKeyBytes([]byte(trimmed))
	}
	if strings.TrimSpace(filePath) == "" {
		return nil, errors.New("master key file path or hex env is required")
	}

	raw, err := os.ReadFile(filePath)
	if err == nil {
		return decodeMasterKeyBytes(raw)
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read master key file: %w", err)
	}

	key := make([]byte, MasterKeyLen)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
		return nil, fmt.Errorf("create master key directory: %w", err)
	}
	encoded := hex.EncodeToString(key) + "\n"
	if err := os.WriteFile(filePath, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("write master key file: %w", err)
	}
	return key, nil
}

func decodeMasterKeyBytes(raw []byte) ([]byte, error) {
	if len(raw) == MasterKeyLen {
		out := make([]byte, MasterKeyLen)
		copy(out, raw)
		return out, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid master key encoding: %w", err)
	}
	if len(decoded) != MasterKeyLen {
		return nil, fmt.Errorf("decoded master key must be %d bytes, got %d", MasterKeyLen, len(decoded))
	}
	return decoded, nil
}

// DeriveKey derives an isolated 32-byte subkey for the given Purpose via HKDF-SHA256.
func (k *KeyRing) DeriveKey(purpose Purpose) ([]byte, error) {
	if k == nil {
		return nil, errors.New("keyring is nil")
	}
	if _, ok := validPurposes[purpose]; !ok {
		return nil, fmt.Errorf("unsupported key purpose: %q", purpose)
	}
	r := hkdf.New(sha256.New, k.masterKey[:], []byte(hkdfStaticSalt), []byte(hkdfInfoPrefix+string(purpose)))
	subkey := make([]byte, 32)
	if _, err := io.ReadFull(r, subkey); err != nil {
		return nil, fmt.Errorf("hkdf derive: %w", err)
	}
	return subkey, nil
}

// Encrypt encrypts plaintext using AES-256-GCM with the purpose-derived subkey and optional AAD,
// returning a "v1:<base64(nonce||ciphertext)>" envelope.
func (k *KeyRing) Encrypt(purpose Purpose, plaintext, aad []byte) (string, error) {
	subkey, err := k.DeriveKey(purpose)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(subkey)
	if err != nil {
		return "", fmt.Errorf("new aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("new gcm: %w", err)
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := aead.Seal(nonce, nonce, plaintext, aad)
	return envelopePrefix + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt verifies the "v1:" envelope and decrypts the ciphertext with the purpose-derived subkey and AAD.
func (k *KeyRing) Decrypt(purpose Purpose, encoded string, aad []byte) ([]byte, error) {
	if !strings.HasPrefix(encoded, envelopePrefix) {
		return nil, errors.New("invalid ciphertext envelope: missing v1: prefix")
	}
	payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, envelopePrefix))
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext base64: %w", err)
	}
	if len(payload) < gcmNonceSize+16 {
		return nil, errors.New("invalid ciphertext: truncated payload")
	}
	subkey, err := k.DeriveKey(purpose)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	nonce := payload[:gcmNonceSize]
	ciphertext := payload[gcmNonceSize:]
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt aes-gcm: %w", err)
	}
	return plaintext, nil
}

// HMACToken computes a hex-encoded HMAC-SHA256 digest of rawToken using the purpose-derived subkey.
func (k *KeyRing) HMACToken(purpose Purpose, rawToken string) (string, error) {
	subkey, err := k.DeriveKey(purpose)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, subkey)
	_, _ = mac.Write([]byte(rawToken))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// NewUUIDv4 generates a random RFC 4122 UUIDv4 string.
func NewUUIDv4() (string, error) {
	u, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("generate uuid v4: %w", err)
	}
	return u.String(), nil
}

// RandomBase62 generates a uniformly distributed CSPRNG Base62 string of the requested length
// (e.g., 22 characters for Agent client tokens).
func RandomBase62(length int) (string, error) {
	if length <= 0 {
		return "", errors.New("length must be positive")
	}
	max := big.NewInt(int64(len(base62Alphabet)))
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("generate base62: %w", err)
		}
		out[i] = base62Alphabet[n.Int64()]
	}
	return string(out), nil
}

// RandomHex generates numBytes of cryptographic randomness encoded as lowercase hex
// (e.g., numBytes=16 produces a 32-character hex subscription token).
func RandomHex(numBytes int) (string, error) {
	if numBytes <= 0 {
		return "", errors.New("numBytes must be positive")
	}
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate random hex: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// RandomSS2022Key generates a pure CSPRNG Base64 key sized for Shadowsocks-2022 multi-user EIH ciphers.
// Only 2022-blake3-aes-128-gcm (16B) and 2022-blake3-aes-256-gcm (32B) are supported.
func RandomSS2022Key(cipherName string) (string, error) {
	var keyLen int
	switch cipherName {
	case "2022-blake3-aes-128-gcm":
		keyLen = 16
	case "2022-blake3-aes-256-gcm":
		keyLen = 32
	default:
		return "", fmt.Errorf("unsupported SS-2022 multi-user cipher %q (allowed: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm)", cipherName)
	}
	buf := make([]byte, keyLen)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate ss-2022 key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

// GenerateX25519Keypair generates an X25519 keypair encoded with RawURLEncoding Base64
// compatible with both Xray-core and sing-box REALITY configurations.
func GenerateX25519Keypair() (privateKey string, publicKey string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate x25519 key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// RandomRealityShortID generates a random hex short ID for REALITY (default 4 bytes => 8 hex chars).
func RandomRealityShortID(numBytes int) (string, error) {
	if numBytes <= 0 {
		numBytes = 4
	}
	if numBytes > 8 {
		return "", errors.New("reality short_id must be at most 8 bytes")
	}
	return RandomHex(numBytes)
}
