package auditlog

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newLog(t *testing.T, dir, name string, n int) (string, []Record) {
	t.Helper()
	path := filepath.Join(dir, name)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	recs := make([]Record, 0, n)
	for i := 0; i < n; i++ {
		rec, err := Append(path, "alice", fmt.Sprintf("action-%d", i+1), fmt.Sprintf("detail %d", i+1), now.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatalf("append %d: %v", i+1, err)
		}
		recs = append(recs, rec)
	}
	return path, recs
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hasError(res Result, sub string) bool {
	for _, e := range res.Errors {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

func requireInvalid(t *testing.T, res Result, sub string) {
	t.Helper()
	if res.Valid {
		t.Fatalf("expected invalid result, got valid: %+v", res)
	}
	if !hasError(res, sub) {
		t.Fatalf("expected an error containing %q, got %v", sub, res.Errors)
	}
}

func flipCharAt(s string, pos int) string {
	b := []byte(s)
	if b[pos] == '0' {
		b[pos] = '1'
	} else {
		b[pos] = '0'
	}
	return string(b)
}

// flipHashChar changes the last hex character of the "hash" field on a JSON line.
func flipHashChar(line string) string {
	const key = `"hash":"`
	idx := strings.LastIndex(line, key)
	if idx < 0 {
		return line
	}
	return flipCharAt(line, idx+len(key)+63)
}

// flipPrevHashChar changes the first hex character of the "prev_hash" field.
func flipPrevHashChar(line string) string {
	const key = `"prev_hash":"`
	idx := strings.LastIndex(line, key)
	if idx < 0 {
		return line
	}
	return flipCharAt(line, idx+len(key))
}

func writeCheckpointFile(t *testing.T, path string, ck Checkpoint) {
	t.Helper()
	data, err := json.MarshalIndent(ck, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writePublicKeyFile(t *testing.T, path string, pub ed25519.PublicKey) {
	t.Helper()
	if err := os.WriteFile(path, []byte(EncodePublicKey(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyValidLog(t *testing.T) {
	path, recs := newLog(t, t.TempDir(), "audit.jsonl", 4)
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid || res.Records != 4 || res.HeadHash != recs[3].Hash {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Errors == nil || len(res.Errors) != 0 {
		t.Fatalf("errors = %#v, want empty non-nil slice", res.Errors)
	}
}

func TestVerifyValidLogWithoutTrailingNewline(t *testing.T) {
	path, _ := newLog(t, t.TempDir(), "audit.jsonl", 2)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.TrimRight(string(data), "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.Records != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestVerifyValidLogWithCRLF(t *testing.T) {
	path, _ := newLog(t, t.TempDir(), "audit.jsonl", 3)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	crlf := strings.ReplaceAll(string(data), "\n", "\r\n")
	if err := os.WriteFile(path, []byte(crlf), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.Records != 3 {
		t.Fatalf("CRLF log did not verify: %+v", res)
	}
}

func TestVerifyEmptyLogIsInvalid(t *testing.T) {
	for _, content := range []string{"", "\n", "  \n\n"} {
		path := filepath.Join(t.TempDir(), "empty.jsonl")
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := Verify(VerifyOptions{LogPath: path})
		if err != nil {
			t.Fatalf("Verify returned error for empty log: %v", err)
		}
		requireInvalid(t, res, "log contains no records")
		if res.Records != 0 || res.HeadHash != "" {
			t.Fatalf("unexpected counts for empty log: %+v", res)
		}
	}
}

func TestVerifyMissingLogIsIOError(t *testing.T) {
	if _, err := Verify(VerifyOptions{LogPath: filepath.Join(t.TempDir(), "missing.jsonl")}); err == nil {
		t.Fatal("Verify returned no error for a missing log")
	}
}

func TestVerifyDetectsModifiedFields(t *testing.T) {
	cases := []struct {
		name     string
		lineIdx  int
		old, new string
	}{
		{"actor", 1, `"actor":"alice"`, `"actor":"mallory"`},
		{"action", 1, `"action":"action-2"`, `"action":"action-x"`},
		{"details", 1, `"details":"detail 2"`, `"details":"detail X"`},
		{"time", 1, `"time":"2026-12-19T10:01:00Z"`, `"time":"2026-12-19T10:09:00Z"`},
		{"seq", 1, `"seq":2,`, `"seq":5,`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _ := newLog(t, t.TempDir(), "audit.jsonl", 3)
			lines := readLines(t, path)
			replaced := strings.Replace(lines[tc.lineIdx], tc.old, tc.new, 1)
			if replaced == lines[tc.lineIdx] {
				t.Fatalf("test setup: %q not found on line %d: %s", tc.old, tc.lineIdx+1, lines[tc.lineIdx])
			}
			lines[tc.lineIdx] = replaced
			writeLines(t, path, lines)
			res, err := Verify(VerifyOptions{LogPath: path})
			if err != nil {
				t.Fatal(err)
			}
			requireInvalid(t, res, fmt.Sprintf("line %d:", tc.lineIdx+1))
		})
	}
}

func TestVerifyDetectsModifiedHash(t *testing.T) {
	path, _ := newLog(t, t.TempDir(), "audit.jsonl", 3)
	lines := readLines(t, path)
	lines[2] = flipHashChar(lines[2])
	writeLines(t, path, lines)
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "line 3: hash mismatch")
}

func TestVerifyDetectsModifiedPrevHash(t *testing.T) {
	path, _ := newLog(t, t.TempDir(), "audit.jsonl", 3)
	lines := readLines(t, path)
	lines[2] = flipPrevHashChar(lines[2])
	writeLines(t, path, lines)
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "line 3: prev_hash does not match previous record hash")
}

func TestVerifyDetectsRemovedMiddleRecord(t *testing.T) {
	path, _ := newLog(t, t.TempDir(), "audit.jsonl", 4)
	lines := readLines(t, path)
	writeLines(t, path, []string{lines[0], lines[2], lines[3]})
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "line 2: seq is 3, expected 2")
	if !hasError(res, "line 2: prev_hash does not match previous record hash") {
		t.Fatalf("expected prev_hash error too, got %v", res.Errors)
	}
}

func TestVerifyDetectsReorderedRecords(t *testing.T) {
	path, _ := newLog(t, t.TempDir(), "audit.jsonl", 4)
	lines := readLines(t, path)
	lines[1], lines[2] = lines[2], lines[1]
	writeLines(t, path, lines)
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "line 2: seq is 3, expected 2")
}

func TestVerifyDetectsUnknownField(t *testing.T) {
	path, _ := newLog(t, t.TempDir(), "audit.jsonl", 3)
	lines := readLines(t, path)
	lines[1] = string(lines[1][:len(lines[1])-1]) + `,"note":"x"}`
	writeLines(t, path, lines)
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "line 2: invalid record")
}

func TestVerifyDetectsMalformedAndEmptyLines(t *testing.T) {
	t.Run("malformed json", func(t *testing.T) {
		path, _ := newLog(t, t.TempDir(), "audit.jsonl", 3)
		lines := readLines(t, path)
		lines[1] = "{not json"
		writeLines(t, path, lines)
		res, err := Verify(VerifyOptions{LogPath: path})
		if err != nil {
			t.Fatal(err)
		}
		requireInvalid(t, res, "line 2: invalid record")
		if res.Records != 1 {
			t.Fatalf("records = %d, want 1", res.Records)
		}
	})
	t.Run("empty line", func(t *testing.T) {
		path, _ := newLog(t, t.TempDir(), "audit.jsonl", 3)
		lines := readLines(t, path)
		writeLines(t, path, []string{lines[0], "", lines[1], lines[2]})
		res, err := Verify(VerifyOptions{LogPath: path})
		if err != nil {
			t.Fatal(err)
		}
		requireInvalid(t, res, "line 2: empty line")
	})
}

func TestVerifyDetectsAppendedRecordAfterTampering(t *testing.T) {
	path, _ := newLog(t, t.TempDir(), "audit.jsonl", 2)
	lines := readLines(t, path)
	lines[0] = strings.Replace(lines[0], `"details":"detail 1"`, `"details":"changed"`, 1)
	writeLines(t, path, lines)
	if _, err := Append(path, "bob", "deploy", "after", time.Date(2026, 12, 19, 10, 5, 0, 0, time.UTC)); err != nil {
		t.Fatalf("Append after tampering: %v", err)
	}
	res, err := Verify(VerifyOptions{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "line 1: hash mismatch")
	if res.Records != 3 {
		t.Fatalf("records = %d, want 3", res.Records)
	}
}

func TestVerifyCheckpointValidAtHead(t *testing.T) {
	dir := t.TempDir()
	path, recs := newLog(t, dir, "audit.jsonl", 3)
	priv, pub := makeKey(t)
	ck, err := NewCheckpoint(recs[2], priv, time.Date(2026, 12, 19, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	ckPath := filepath.Join(dir, "checkpoint.json")
	writeCheckpointFile(t, ckPath, ck)

	res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath})
	if err != nil {
		t.Fatalf("Verify with checkpoint: %v", err)
	}
	if !res.Valid || res.Records != 3 || res.HeadHash != recs[2].Hash {
		t.Fatalf("unexpected result: %+v", res)
	}

	pubPath := filepath.Join(dir, "pub.key")
	writePublicKeyFile(t, pubPath, pub)
	res, err = Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath, PublicKeyPath: pubPath})
	if err != nil {
		t.Fatalf("Verify with explicit public key: %v", err)
	}
	if !res.Valid {
		t.Fatalf("unexpected result with public key file: %+v", res)
	}
}

func TestVerifyCheckpointValidWhenLogGrew(t *testing.T) {
	dir := t.TempDir()
	path, recs := newLog(t, dir, "audit.jsonl", 4)
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(recs[1], priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ckPath := filepath.Join(dir, "checkpoint.json")
	writeCheckpointFile(t, ckPath, ck)
	res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.Records != 4 {
		t.Fatalf("checkpoint below head should verify: %+v", res)
	}
}

func TestVerifyCheckpointDetectsTruncation(t *testing.T) {
	dir := t.TempDir()
	path, recs := newLog(t, dir, "audit.jsonl", 4)
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(recs[2], priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ckPath := filepath.Join(dir, "checkpoint.json")
	writeCheckpointFile(t, ckPath, ck)
	writeLines(t, path, readLines(t, path)[:2])
	res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "log truncated: checkpoint seq 3 not present")
}

func TestVerifyCheckpointDetectsForkAtSameSeq(t *testing.T) {
	dir := t.TempDir()
	pathA, recs := newLog(t, dir, "a.jsonl", 3)
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(recs[2], priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ckPath := filepath.Join(dir, "checkpoint.json")
	writeCheckpointFile(t, ckPath, ck)

	pathB := filepath.Join(dir, "b.jsonl")
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if _, err := Append(pathB, "mallory", "other", "x", now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	_ = pathA
	res, err := Verify(VerifyOptions{LogPath: pathB, CheckpointPath: ckPath})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "checkpoint mismatch at seq 3")
}

func TestVerifyCheckpointWrongKey(t *testing.T) {
	dir := t.TempDir()
	path, recs := newLog(t, dir, "audit.jsonl", 2)
	priv, _ := makeKey(t)
	_, otherPub := makeKey(t)
	ck, err := NewCheckpoint(recs[1], priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ckPath := filepath.Join(dir, "checkpoint.json")
	writeCheckpointFile(t, ckPath, ck)
	pubPath := filepath.Join(dir, "other.pub")
	writePublicKeyFile(t, pubPath, otherPub)

	res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath, PublicKeyPath: pubPath})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "does not match checkpoint public_key")
}

func TestVerifyCheckpointTamperedSignature(t *testing.T) {
	dir := t.TempDir()
	path, recs := newLog(t, dir, "audit.jsonl", 2)
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(recs[1], priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ck.Signature = flipCharAt(ck.Signature, 0)
	ckPath := filepath.Join(dir, "checkpoint.json")
	writeCheckpointFile(t, ckPath, ck)
	res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "checkpoint: checkpoint signature invalid")
}

func TestVerifyCheckpointTamperedFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(c *Checkpoint)
		want   string
	}{
		{"seq", func(c *Checkpoint) { c.Seq = 1 }, "checkpoint signature invalid"},
		{"hash", func(c *Checkpoint) { c.Hash = strings.Repeat("a", 64) }, "checkpoint signature invalid"},
		{"public key", func(c *Checkpoint) { c.PublicKey = strings.Repeat("0", 64) }, "checkpoint signature invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path, recs := newLog(t, dir, "audit.jsonl", 3)
			priv, _ := makeKey(t)
			ck, err := NewCheckpoint(recs[2], priv, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(&ck)
			ckPath := filepath.Join(dir, "checkpoint.json")
			writeCheckpointFile(t, ckPath, ck)
			res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath})
			if err != nil {
				t.Fatal(err)
			}
			requireInvalid(t, res, tc.want)
		})
	}
}

func TestVerifyCheckpointCorruptFiles(t *testing.T) {
	dir := t.TempDir()
	path, recs := newLog(t, dir, "audit.jsonl", 2)
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(recs[1], priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("corrupt json", func(t *testing.T) {
		bad := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(bad, []byte("{not json"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: bad})
		if err != nil {
			t.Fatalf("corrupt checkpoint should not be an IO error: %v", err)
		}
		requireInvalid(t, res, "checkpoint is not valid")
	})

	t.Run("extra field", func(t *testing.T) {
		data, err := json.Marshal(ck)
		if err != nil {
			t.Fatal(err)
		}
		extra := filepath.Join(dir, "extra.json")
		if err := os.WriteFile(extra, append(data[:len(data)-1], []byte(`,"x":1}`)...), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: extra})
		if err != nil {
			t.Fatal(err)
		}
		requireInvalid(t, res, "checkpoint is not valid")
	})

	t.Run("missing checkpoint file", func(t *testing.T) {
		if _, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: filepath.Join(dir, "nope.json")}); err == nil {
			t.Fatal("missing checkpoint file should return an IO error")
		}
	})

	t.Run("missing public key file", func(t *testing.T) {
		ckPath := filepath.Join(dir, "ck.json")
		writeCheckpointFile(t, ckPath, ck)
		if _, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath, PublicKeyPath: filepath.Join(dir, "nope.pub")}); err == nil {
			t.Fatal("missing public key file should return an IO error")
		}
	})

	t.Run("bad public key file", func(t *testing.T) {
		ckPath := filepath.Join(dir, "ck2.json")
		writeCheckpointFile(t, ckPath, ck)
		badPub := filepath.Join(dir, "bad.pub")
		if err := os.WriteFile(badPub, []byte("not hex\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath, PublicKeyPath: badPub}); err == nil {
			t.Fatal("bad public key file should return an error")
		}
	})
}

func TestVerifyCheckpointOnEmptyLog(t *testing.T) {
	dir := t.TempDir()
	path, recs := newLog(t, dir, "audit.jsonl", 2)
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(recs[1], priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ckPath := filepath.Join(dir, "checkpoint.json")
	writeCheckpointFile(t, ckPath, ck)
	writeLines(t, path, nil)
	res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "log contains no records")
}

func TestVerifyCheckpointDetectsTamperedLog(t *testing.T) {
	dir := t.TempDir()
	path, recs := newLog(t, dir, "audit.jsonl", 3)
	priv, _ := makeKey(t)
	ck, err := NewCheckpoint(recs[2], priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ckPath := filepath.Join(dir, "checkpoint.json")
	writeCheckpointFile(t, ckPath, ck)
	lines := readLines(t, path)
	lines[0] = strings.Replace(lines[0], `"actor":"alice"`, `"actor":"mallory"`, 1)
	writeLines(t, path, lines)
	res, err := Verify(VerifyOptions{LogPath: path, CheckpointPath: ckPath})
	if err != nil {
		t.Fatal(err)
	}
	requireInvalid(t, res, "line 1: hash mismatch")
	if len(res.Errors) != 1 {
		t.Fatalf("expected only the hash mismatch error, got %v", res.Errors)
	}
}
