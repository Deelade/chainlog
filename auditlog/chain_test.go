package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppendCreatesAndChains(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	r1, err := Append(path, "alice", "login", "ok", now)
	if err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if r1.Seq != 1 || r1.PrevHash != GenesisPrevHash || r1.Hash != r1.ComputedHash() {
		t.Fatalf("unexpected first record: %+v", r1)
	}
	r2, err := Append(path, "bob", "deploy", "v1", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	if r2.Seq != 2 || r2.PrevHash != r1.Hash || r2.Hash != r2.ComputedHash() {
		t.Fatalf("unexpected second record: %+v", r2)
	}
	r3, err := Append(path, "carol", "logout", "", now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("Append 3: %v", err)
	}
	if r3.Seq != 3 || r3.PrevHash != r2.Hash || r3.Details != "" {
		t.Fatalf("unexpected third record: %+v", r3)
	}

	recs, err := ReadRecords(path)
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("got %d records, want 3", len(recs))
	}
	if recs[0].Hash != r1.Hash || recs[1].Hash != r2.Hash || recs[2].Hash != r3.Hash {
		t.Fatalf("records read back do not match appended records")
	}
	if recs[1].PrevHash != recs[0].Hash || recs[2].PrevHash != recs[1].Hash {
		t.Fatalf("prev_hash links are broken")
	}
}

func TestAppendTimeConvertedToUTC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	zone := time.FixedZone("UTC+2", 2*60*60)
	local := time.Date(2026, 12, 19, 12, 0, 0, 0, zone)
	rec, err := Append(path, "alice", "login", "", local)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Time != "2026-12-19T10:00:00Z" {
		t.Fatalf("time = %q, want 2026-12-19T10:00:00Z", rec.Time)
	}
	if !strings.HasSuffix(rec.Time, "Z") {
		t.Fatalf("time does not end in Z: %q", rec.Time)
	}
}

func TestAppendRejectsEmptyActorOrAction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	cases := []struct{ actor, action string }{
		{"", "login"},
		{"alice", ""},
		{"   ", "login"},
		{"alice", " \t "},
	}
	for _, tc := range cases {
		if _, err := Append(path, tc.actor, tc.action, "", time.Now()); err == nil {
			t.Errorf("Append(%q, %q) succeeded, want error", tc.actor, tc.action)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("log file was created for a rejected append")
	}
}

func TestAppendOnEmptyFileStartsAtSeq1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	rec, err := Append(path, "alice", "login", "", time.Now())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if rec.Seq != 1 || rec.PrevHash != GenesisPrevHash {
		t.Fatalf("first record = %+v, want seq 1 with genesis prev_hash", rec)
	}
}

func TestAppendRefusesCorruptLastLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("{\"seq\":1}\nnot json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Append(path, "alice", "login", "", time.Now())
	if err == nil {
		t.Fatal("Append extended a log with a corrupt last line")
	}
	if !strings.Contains(err.Error(), "refusing to append") {
		t.Fatalf("error = %v, want refusal message", err)
	}
}

func TestAppendRefusesTamperedLastHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	rec := fixedRec()
	rec.Hash = strings.Repeat("0", 64)
	line, err := EncodeRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(line, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Append(path, "alice", "login", "", time.Now())
	if err == nil {
		t.Fatal("Append extended a log whose last record hash does not match")
	}
	if !strings.Contains(err.Error(), "refusing to append") {
		t.Fatalf("error = %v, want refusal message", err)
	}
}

func TestAppendSkipsTrailingBlankLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if _, err := Append(path, "alice", "login", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	rec, err := Append(path, "bob", "logout", "", time.Now())
	if err != nil {
		t.Fatalf("Append after trailing blank lines: %v", err)
	}
	if rec.Seq != 2 {
		t.Fatalf("seq = %d, want 2", rec.Seq)
	}
}

func TestAppendToMissingDirectoryFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "audit.jsonl")
	if _, err := Append(path, "alice", "login", "", time.Now()); err == nil {
		t.Fatal("Append succeeded in a missing directory")
	}
}

func TestAppendPersistsOneJSONLinePerRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		if _, err := Append(path, "alice", "ping", "d", now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), "\n") {
		t.Fatal("log file does not end with a newline")
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4", len(lines))
	}
	for i, line := range lines {
		rec, err := ParseRecord([]byte(line))
		if err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if rec.Seq != i+1 {
			t.Fatalf("line %d: seq = %d, want %d", i+1, rec.Seq, i+1)
		}
	}
}

func TestReadRecordsEmptyAndMissing(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadRecords(filepath.Join(dir, "missing.jsonl")); err == nil {
		t.Fatal("ReadRecords succeeded for a missing file")
	}
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, []byte("\n \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRecords(empty); err == nil || !strings.Contains(err.Error(), "no records") {
		t.Fatalf("ReadRecords(empty) error = %v, want 'no records'", err)
	}
}

func TestReadRecordsReportsLineNumberForCorruptLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	if _, err := Append(path, "alice", "login", "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := Append(path, "bob", "deploy", "", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	lines[1] = "{broken"
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = ReadRecords(path)
	if err == nil {
		t.Fatal("ReadRecords succeeded on a corrupt line")
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("error = %v, want mention of line 2", err)
	}
}
