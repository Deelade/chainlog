// Package auditlog implements a tamper-evident, hash-chained audit log with
// Ed25519-signed checkpoints.
//
// Records are stored as JSON Lines: one JSON object per line. Each record
// contains the hash of the previous record, so changing, deleting or
// reordering any record breaks the chain. Signed checkpoints pin a record
// number and hash to an Ed25519 key, which also detects truncation.
package auditlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// GenesisPrevHash is the prev_hash of record 1.
var GenesisPrevHash = strings.Repeat("0", 64)

// Record is one audit log entry. The JSON field names are part of the file
// format: seq, time, actor, action, details, prev_hash, hash.
type Record struct {
	Seq      int    `json:"seq"`
	Time     string `json:"time"`
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Details  string `json:"details"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// CanonicalBytes returns the exact byte string that is hashed for a record.
//
// The encoding is length-prefixed: every field, in fixed order
// (seq, time, actor, action, details, prev_hash), is written as
//
//	<decimal byte length>:<field value>\n
//
// The length prefix makes field boundaries unambiguous. Moving bytes between
// fields (for example actor "ab" + action "c" versus actor "a" + action "bc")
// always changes the input, and a field that contains ':' or '\n' cannot be
// confused with a boundary. The hash field itself is not part of the input.
func CanonicalBytes(seq int, timestamp, actor, action, details, prevHash string) []byte {
	fields := []string{strconv.Itoa(seq), timestamp, actor, action, details, prevHash}
	var b bytes.Buffer
	for _, f := range fields {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// ComputeHash returns the lowercase hex SHA-256 of the canonical encoding.
func ComputeHash(seq int, timestamp, actor, action, details, prevHash string) string {
	sum := sha256.Sum256(CanonicalBytes(seq, timestamp, actor, action, details, prevHash))
	return hex.EncodeToString(sum[:])
}

// ComputedHash returns the hash this record should have, recomputed from its
// fields.
func (r Record) ComputedHash() string {
	return ComputeHash(r.Seq, r.Time, r.Actor, r.Action, r.Details, r.PrevHash)
}

// IsHex64 reports whether s is exactly 64 lowercase hexadecimal characters.
func IsHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Validate checks that the record fields are well formed. It does not check
// the hash against the fields; use ComputedHash for that.
func (r Record) Validate() error {
	if r.Seq < 1 {
		return fmt.Errorf("seq must be >= 1, got %d", r.Seq)
	}
	if r.Time == "" {
		return errors.New("time is empty")
	}
	t, err := time.Parse(time.RFC3339, r.Time)
	if err != nil {
		return fmt.Errorf("time is not RFC3339: %v", err)
	}
	if t.Location() != time.UTC {
		return errors.New("time must be UTC (end with Z)")
	}
	if r.Actor == "" {
		return errors.New("actor is empty")
	}
	if r.Action == "" {
		return errors.New("action is empty")
	}
	if !IsHex64(r.PrevHash) {
		return errors.New("prev_hash must be 64 lowercase hex characters")
	}
	if !IsHex64(r.Hash) {
		return errors.New("hash must be 64 lowercase hex characters")
	}
	return nil
}

// ParseRecord decodes exactly one JSON record from line. Unknown fields,
// trailing data and missing or malformed fields are rejected.
func ParseRecord(line []byte) (Record, error) {
	var r Record
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Record{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Record{}, errors.New("unexpected data after JSON object")
	}
	if err := r.Validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}

// EncodeRecord returns the single-line JSON encoding of r, without a newline.
func EncodeRecord(r Record) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}
