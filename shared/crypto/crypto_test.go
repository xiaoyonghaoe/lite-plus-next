package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOrGenerateMasterKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "master.key")

	k1, err := LoadOrGenerateMasterKey(keyPath, "")
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	if len(k1) != MasterKeyLen {
		t.Fatalf("expected 32 bytes, got %d", len(k1))
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %04o", perm)
	}

	k2, err := LoadOrGenerateMasterKey(keyPath, "")
	if err != nil {
		t.Fatalf("reload master key: %v", err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatalf("reloaded key differs from generated key")
	}

	envKey, err := LoadOrGenerateMasterKey("", hex.EncodeToString(k1))
	if err != nil {
		t.Fatalf("load from env hex: %v", err)
	}
	if !bytes.Equal(k1, envKey) {
		t.Fatalf("env key mismatch")
	}
}

func TestHKDFDomainSeparationAndAESGCM(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, MasterKeyLen)
	kr, err := NewKeyRing(master)
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}

	kA, err := kr.DeriveKey(PurposeUserCreds)
	if err != nil {
		t.Fatalf("derive user creds: %v", err)
	}
	kB, err := kr.DeriveKey(PurposeTOTPSecret)
	if err != nil {
		t.Fatalf("derive totp: %v", err)
	}
	if bytes.Equal(kA, kB) {
		t.Fatalf("distinct purposes must derive distinct subkeys")
	}

	aad := []byte("user_inbound_credentials:u1:inb1")
	enc, err := kr.Encrypt(PurposeUserCreds, []byte("super-secret-password"), aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(enc, "v1:") {
		t.Fatalf("expected v1: prefix, got %q", enc)
	}

	dec, err := kr.Decrypt(PurposeUserCreds, enc, aad)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(dec) != "super-secret-password" {
		t.Fatalf("unexpected plaintext: %q", string(dec))
	}

	// Wrong AAD must fail authentication.
	if _, err := kr.Decrypt(PurposeUserCreds, enc, []byte("wrong-aad")); err == nil {
		t.Fatalf("expected error on mismatched AAD")
	}

	// Wrong Purpose must fail authentication.
	if _, err := kr.Decrypt(PurposeCFToken, enc, aad); err == nil {
		t.Fatalf("expected error on mismatched purpose")
	}

	// HMAC isolation across purposes.
	h1, err := kr.HMACToken(PurposeSessionHMAC, "tok-123")
	if err != nil {
		t.Fatalf("hmac session: %v", err)
	}
	h2, err := kr.HMACToken(PurposeAPITokenHMAC, "tok-123")
	if err != nil {
		t.Fatalf("hmac api: %v", err)
	}
	if h1 == h2 || len(h1) != 64 {
		t.Fatalf("unexpected hmac output: h1=%q h2=%q", h1, h2)
	}
}

func TestCSPRNGHelpers(t *testing.T) {
	u1, err := NewUUIDv4()
	if err != nil || len(u1) != 36 {
		t.Fatalf("unexpected uuid: %q err=%v", u1, err)
	}

	b62, err := RandomBase62(22)
	if err != nil || len(b62) != 22 {
		t.Fatalf("unexpected base62: %q err=%v", b62, err)
	}

	subTok, err := RandomHex(16)
	if err != nil || len(subTok) != 32 {
		t.Fatalf("unexpected sub token: %q err=%v", subTok, err)
	}

	ss128, err := RandomSS2022Key("2022-blake3-aes-128-gcm")
	if err != nil {
		t.Fatalf("ss128 key: %v", err)
	}
	raw128, err := base64.StdEncoding.DecodeString(ss128)
	if err != nil || len(raw128) != 16 {
		t.Fatalf("expected 16B ss128 key, got len=%d err=%v", len(raw128), err)
	}

	ss256, err := RandomSS2022Key("2022-blake3-aes-256-gcm")
	if err != nil {
		t.Fatalf("ss256 key: %v", err)
	}
	raw256, err := base64.StdEncoding.DecodeString(ss256)
	if err != nil || len(raw256) != 32 {
		t.Fatalf("expected 32B ss256 key, got len=%d err=%v", len(raw256), err)
	}

	if _, err := RandomSS2022Key("2022-blake3-chacha20-poly1305"); err == nil {
		t.Fatalf("chacha20-poly1305 must be rejected for multi-user EIH")
	}

	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatalf("x25519 keypair: %v", err)
	}
	if priv == "" || pub == "" || priv == pub {
		t.Fatalf("invalid x25519 keypair: priv=%q pub=%q", priv, pub)
	}

	sid, err := RandomRealityShortID(4)
	if err != nil || len(sid) != 8 {
		t.Fatalf("unexpected short id: %q err=%v", sid, err)
	}
}
