package auditlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return priv, pub
}

func TestKeyPairEncodeDecode(t *testing.T) {
	priv, pub := makeKey(t)
	privHex := EncodePrivateKey(priv)
	pubHex := EncodePublicKey(pub)
	if len(privHex) != 64 || len(pubHex) != 64 {
		t.Fatalf("hex key lengths = %d, %d; want 64, 64", len(privHex), len(pubHex))
	}
	gotPriv, err := DecodePrivateKey(privHex + "\n")
	if err != nil {
		t.Fatalf("DecodePrivateKey: %v", err)
	}
	gotPub, err := DecodePublicKey(pubHex + "\n")
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}
	if !priv.Equal(gotPriv) || !pub.Equal(gotPub) {
		t.Fatal("decoded keys do not equal the generated keys")
	}
}

func TestSaveAndLoadKeys(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.key")
	pubPath := filepath.Join(dir, "pub.key")
	priv, pub := makeKey(t)
	if err := SaveKeyPair(privPath, pubPath, priv, pub); err != nil {
		t.Fatalf("SaveKeyPair: %v", err)
	}
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 600", info.Mode().Perm())
	}
	gotPriv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	gotPub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}
	if !priv.Equal(gotPriv) || !pub.Equal(gotPub) {
		t.Fatal("loaded keys do not match the saved keys")
	}
}

func TestSaveKeyPairRefusesOverwrite(t *testing.T) {
	priv, pub := makeKey(t)

	t.Run("private exists", func(t *testing.T) {
		dir := t.TempDir()
		privPath := filepath.Join(dir, "priv.key")
		pubPath := filepath.Join(dir, "pub.key")
		if err := os.WriteFile(privPath, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := SaveKeyPair(privPath, pubPath, priv, pub)
		if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
			t.Fatalf("error = %v, want overwrite refusal", err)
		}
		got, _ := os.ReadFile(privPath)
		if string(got) != "keep" {
			t.Fatal("existing private key was modified")
		}
		if _, err := os.Stat(pubPath); !os.IsNotExist(err) {
			t.Fatal("public key file was written even though saving was refused")
		}
	})

	t.Run("public exists", func(t *testing.T) {
		dir := t.TempDir()
		privPath := filepath.Join(dir, "priv.key")
		pubPath := filepath.Join(dir, "pub.key")
		if err := os.WriteFile(pubPath, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := SaveKeyPair(privPath, pubPath, priv, pub)
		if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
			t.Fatalf("error = %v, want overwrite refusal", err)
		}
		if _, err := os.Stat(privPath); !os.IsNotExist(err) {
			t.Fatal("private key file was written even though saving was refused")
		}
	})
}

func TestDecodeKeyRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		priv string
		pub  string
	}{
		{"empty", "", ""},
		{"not hex", "zz", "zz"},
		{"too short", "abcd", "abcd"},
		{"too long", strings.Repeat("ab", 64), strings.Repeat("ab", 64)},
	}
	for _, tc := range cases {
		if _, err := DecodePrivateKey(tc.priv); err == nil {
			t.Errorf("%s: DecodePrivateKey accepted %q", tc.name, tc.priv)
		}
		if _, err := DecodePublicKey(tc.pub); err == nil {
			t.Errorf("%s: DecodePublicKey accepted %q", tc.name, tc.pub)
		}
	}
}

func TestLoadKeyMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.key")
	if _, err := LoadPrivateKey(missing); err == nil {
		t.Fatal("LoadPrivateKey succeeded for a missing file")
	}
	if _, err := LoadPublicKey(missing); err == nil {
		t.Fatal("LoadPublicKey succeeded for a missing file")
	}
}

func TestCheckpointPayloadExact(t *testing.T) {
	h := strings.Repeat("ab", 32)
	got := string(CheckpointPayload(3, h))
	want := "chainlog-checkpoint-v1\n3\n" + h
	if got != want {
		t.Fatalf("CheckpointPayload = %q, want %q", got, want)
	}
}

func TestNewCheckpointAndVerify(t *testing.T) {
	priv, pub := makeKey(t)
	rec := fixedRec()
	now := time.Date(2026, 12, 19, 11, 30, 0, 0, time.UTC)
	ck, err := NewCheckpoint(rec, priv, now)
	if err != nil {
		t.Fatalf("NewCheckpoint: %v", err)
	}
	if ck.Version != CheckpointVersion || ck.Seq != rec.Seq || ck.Hash != rec.Hash {
		t.Fatalf("unexpected checkpoint fields: %+v", ck)
	}
	if ck.SignedAt != "2026-12-19T11:30:00Z" {
		t.Fatalf("signed_at = %q", ck.SignedAt)
	}
	if ck.PublicKey != EncodePublicKey(pub) {
		t.Fatal("checkpoint public_key does not match the signing key")
	}
	if err := VerifyCheckpointSignature(ck, pub); err != nil {
		t.Fatalf("VerifyCheckpointSignature with explicit key: %v", err)
	}
	if err := VerifyCheckpointSignature(ck, nil); err != nil {
		t.Fatalf("VerifyCheckpointSignature with embedded key: %v", err)
	}
}

func TestNewCheckpointRejectsInvalidInputs(t *testing.T) {
	priv, _ := makeKey(t)
	bad := fixedRec()
	bad.Hash = "short"
	if _, err := NewCheckpoint(bad, priv, time.Now()); err == nil {
		t.Fatal("NewCheckpoint accepted an invalid record")
	}
	rec := fixedRec()
	if _, err := NewCheckpoint(rec, ed25519.PrivateKey{1, 2, 3}, time.Now()); err == nil {
		t.Fatal("NewCheckpoint accepted a short private key")
	}
}

func TestVerifyCheckpointSignatureWrongKey(t *testing.T) {
	priv, _ := makeKey(t)
	_, otherPub := makeKey(t)
	ck, err := NewCheckpoint(fixedRec(), priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyCheckpointSignature(ck, otherPub)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("error = %v, want public key mismatch", err)
	}
}

func TestVerifyCheckpointSignatureDetectsTampering(t *testing.T) {
	priv, pub := makeKey(t)
	ck, err := NewCheckpoint(fixedRec(), priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(c *Checkpoint)
		want   string
	}{
		{"hash", func(c *Checkpoint) { c.Hash = strings.Repeat("a", 64) }, "signature invalid"},
		{"seq", func(c *Checkpoint) { c.Seq = 2 }, "signature invalid"},
		{"signature", func(c *Checkpoint) {
			sig := []byte(c.Signature)
			if sig[0] == '0' {
				sig[0] = '1'
			} else {
				sig[0] = '0'
			}
			c.Signature = string(sig)
		}, "signature invalid"},
		{"version", func(c *Checkpoint) { c.Version = 2 }, "unsupported checkpoint version"},
		{"seq zero", func(c *Checkpoint) { c.Seq = 0 }, "seq must be >= 1"},
		{"hash not hex", func(c *Checkpoint) { c.Hash = strings.Repeat("z", 64) }, "hash must be 64"},
		{"bad signed_at", func(c *Checkpoint) { c.SignedAt = "now" }, "signed_at"},
		{"public key not hex", func(c *Checkpoint) { c.PublicKey = "zz" }, "public_key invalid"},
		{"signature not hex", func(c *Checkpoint) { c.Signature = "zz" }, "signature is not valid hex"},
		{"signature short", func(c *Checkpoint) { c.Signature = hex.EncodeToString([]byte{1, 2}) }, "signature is not valid hex"},
	}
	for _, tc := range cases {
		c := ck
		tc.mutate(&c)
		err := VerifyCheckpointSignature(c, pub)
		if err == nil {
			t.Errorf("%s: tampered checkpoint verified", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestCheckpointJSONRoundTrip(t *testing.T) {
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(fixedRec(), priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(ck, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCheckpoint(data)
	if err != nil {
		t.Fatalf("ParseCheckpoint: %v", err)
	}
	if got != ck {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, ck)
	}
}

func TestParseCheckpointStrict(t *testing.T) {
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(fixedRec(), priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(ck)
	if err != nil {
		t.Fatal(err)
	}
	withExtra := string(data[:len(data)-1]) + `,"extra":1}`
	if _, err := ParseCheckpoint([]byte(withExtra)); err == nil {
		t.Fatal("ParseCheckpoint accepted an unknown field")
	}
	trailing := append(append([]byte{}, data...), []byte(" {}")...)
	if _, err := ParseCheckpoint(trailing); err == nil {
		t.Fatal("ParseCheckpoint accepted trailing data")
	}
	if _, err := ParseCheckpoint([]byte("{not json")); err == nil {
		t.Fatal("ParseCheckpoint accepted malformed JSON")
	}
}
