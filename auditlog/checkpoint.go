package auditlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// CheckpointVersion is the only supported checkpoint format version.
const CheckpointVersion = 1

const checkpointPrefix = "chainlog-checkpoint-v1"

// Checkpoint is a signed statement that the log record with number Seq has
// hash Hash. It detects truncation and forks of the log.
type Checkpoint struct {
	Version   int    `json:"version"`
	Seq       int    `json:"seq"`
	Hash      string `json:"hash"`
	SignedAt  string `json:"signed_at"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

// CheckpointPayload returns the exact bytes that are signed for a checkpoint:
//
//	chainlog-checkpoint-v1\n<seq>\n<hash>
func CheckpointPayload(seq int, hash string) []byte {
	return []byte(fmt.Sprintf("%s\n%d\n%s", checkpointPrefix, seq, hash))
}

// GenerateKeyPair creates a new Ed25519 key pair.
func GenerateKeyPair() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// EncodePrivateKey returns the hex encoding of the 32-byte private key seed.
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	return hex.EncodeToString(priv.Seed())
}

// EncodePublicKey returns the hex encoding of the public key.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return hex.EncodeToString(pub)
}

// DecodePrivateKey parses a hex-encoded 32-byte Ed25519 seed.
func DecodePrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("private key is not hex: %v", err)
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("private key must be %d bytes, got %d", ed25519.SeedSize, len(raw))
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// DecodePublicKey parses a hex-encoded Ed25519 public key.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("public key is not hex: %v", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// writeNewFile writes data to a new file and fails if the path already exists.
func writeNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %s", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// SaveKeyPair writes the private key (hex seed, mode 0600) and the public key
// (hex, mode 0644). It refuses to overwrite existing files.
func SaveKeyPair(privatePath, publicPath string, priv ed25519.PrivateKey, pub ed25519.PublicKey) error {
	if _, err := os.Stat(privatePath); err == nil {
		return fmt.Errorf("refusing to overwrite existing file %s", privatePath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(publicPath); err == nil {
		return fmt.Errorf("refusing to overwrite existing file %s", publicPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeNewFile(privatePath, []byte(EncodePrivateKey(priv)+"\n"), 0o600); err != nil {
		return err
	}
	if err := writeNewFile(publicPath, []byte(EncodePublicKey(pub)+"\n"), 0o644); err != nil {
		return err
	}
	return nil
}

// LoadPrivateKey reads a hex-encoded Ed25519 private key seed from path.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodePrivateKey(string(data))
}

// LoadPublicKey reads a hex-encoded Ed25519 public key from path.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodePublicKey(string(data))
}

// NewCheckpoint signs a checkpoint for rec with priv. The checkpoint embeds
// the matching public key.
func NewCheckpoint(rec Record, priv ed25519.PrivateKey, now time.Time) (Checkpoint, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Checkpoint{}, errors.New("invalid private key")
	}
	if err := rec.Validate(); err != nil {
		return Checkpoint{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	ck := Checkpoint{
		Version:   CheckpointVersion,
		Seq:       rec.Seq,
		Hash:      rec.Hash,
		SignedAt:  now.UTC().Format(time.RFC3339),
		PublicKey: EncodePublicKey(pub),
	}
	ck.Signature = hex.EncodeToString(ed25519.Sign(priv, CheckpointPayload(ck.Seq, ck.Hash)))
	return ck, nil
}

// ParseCheckpoint decodes a checkpoint JSON document. Unknown fields and
// trailing data are rejected.
func ParseCheckpoint(data []byte) (Checkpoint, error) {
	var ck Checkpoint
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ck); err != nil {
		return Checkpoint{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Checkpoint{}, errors.New("unexpected data after JSON object")
	}
	return ck, nil
}

// VerifyCheckpointSignature checks the checkpoint structure and its Ed25519
// signature. When pub is nil, the public key embedded in the checkpoint is
// used. When pub is given, it must match the embedded key.
func VerifyCheckpointSignature(ck Checkpoint, pub ed25519.PublicKey) error {
	if ck.Version != CheckpointVersion {
		return fmt.Errorf("unsupported checkpoint version %d", ck.Version)
	}
	if ck.Seq < 1 {
		return errors.New("checkpoint seq must be >= 1")
	}
	if !IsHex64(ck.Hash) {
		return errors.New("checkpoint hash must be 64 lowercase hex characters")
	}
	if _, err := time.Parse(time.RFC3339, ck.SignedAt); err != nil {
		return errors.New("checkpoint signed_at is not RFC3339")
	}
	embedded, err := DecodePublicKey(ck.PublicKey)
	if err != nil {
		return fmt.Errorf("checkpoint public_key invalid: %v", err)
	}
	if pub != nil && !pub.Equal(embedded) {
		return errors.New("provided public key does not match checkpoint public_key")
	}
	sig, err := hex.DecodeString(ck.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("checkpoint signature is not valid hex")
	}
	if !ed25519.Verify(embedded, CheckpointPayload(ck.Seq, ck.Hash), sig) {
		return errors.New("checkpoint signature invalid")
	}
	return nil
}
