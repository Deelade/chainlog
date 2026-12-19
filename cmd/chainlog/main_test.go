package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chainlog/auditlog"
)

func testTime() time.Time {
	return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func mustOK(t *testing.T, code int, out, errOut string) {
	t.Helper()
	if code != 0 {
		t.Fatalf("exit code = %d, want 0\nstdout: %s\nstderr: %s", code, out, errOut)
	}
}

type verifyJSON struct {
	Valid    bool     `json:"valid"`
	Records  int      `json:"records"`
	HeadHash string   `json:"head_hash"`
	Errors   []string `json:"errors"`
}

func TestCLIVersion(t *testing.T) {
	code, out, errOut := runCLI(t, "version")
	mustOK(t, code, out, errOut)
	if out != "chainlog 0.1.0\n" {
		t.Fatalf("stdout = %q, want %q", out, "chainlog 0.1.0\n")
	}
}

func TestCLIHelpAndNoArgs(t *testing.T) {
	for _, flag := range []string{"help", "--help", "-h"} {
		code, out, errOut := runCLI(t, flag)
		mustOK(t, code, out, errOut)
		if !strings.Contains(out, "Usage:") || !strings.Contains(out, "verify") {
			t.Fatalf("%s output missing usage: %q", flag, out)
		}
	}
	code, out, errOut := runCLI(t)
	if code != 2 {
		t.Fatalf("no args exit code = %d, want 2", code)
	}
	if out != "" || !strings.Contains(errOut, "Usage:") {
		t.Fatalf("no args: stdout=%q stderr=%q", out, errOut)
	}
	code, _, errOut = runCLI(t, "verify", "--help")
	if code != 0 || !strings.Contains(errOut, "Usage: chainlog verify") {
		t.Fatalf("verify --help: code=%d stderr=%q", code, errOut)
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	code, out, errOut := runCLI(t, "frobnicate")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if out != "" || !strings.Contains(errOut, `unknown command "frobnicate"`) {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
}

func TestCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.key")
	pub := filepath.Join(dir, "pub.key")
	logPath := filepath.Join(dir, "audit.jsonl")
	ckPath := filepath.Join(dir, "checkpoint.json")

	code, out, errOut := runCLI(t, "genkey", "--private", priv, "--public", pub)
	mustOK(t, code, out, errOut)
	if !strings.Contains(out, "wrote private key") || !strings.Contains(out, "wrote public key") {
		t.Fatalf("genkey output: %q", out)
	}
	for _, p := range []string{priv, pub} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("key file %s missing: %v", p, err)
		}
	}

	entries := [][3]string{
		{"alice", "login", "from 10.0.0.5"},
		{"bob", "deploy", "release v1"},
		{"alice", "logout", ""},
	}
	var lastHash string
	for i, e := range entries {
		code, out, errOut = runCLI(t, "append", "--log", logPath, "--actor", e[0], "--action", e[1], "--details", e[2])
		mustOK(t, code, out, errOut)
		if !strings.HasSuffix(out, "\n") {
			t.Fatalf("append output has no newline: %q", out)
		}
		var rec auditlog.Record
		if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &rec); err != nil {
			t.Fatalf("append output is not JSON: %v (%q)", err, out)
		}
		if rec.Seq != i+1 {
			t.Fatalf("record seq = %d, want %d", rec.Seq, i+1)
		}
		if rec.Hash != rec.ComputedHash() {
			t.Fatalf("record hash does not match its fields")
		}
		lastHash = rec.Hash
	}

	code, out, errOut = runCLI(t, "checkpoint", "--log", logPath, "--key", priv, "--out", ckPath)
	mustOK(t, code, out, errOut)
	if !strings.Contains(out, "checkpoint seq=3") {
		t.Fatalf("checkpoint output: %q", out)
	}
	data, err := os.ReadFile(ckPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck map[string]any
	if err := json.Unmarshal(data, &ck); err != nil {
		t.Fatalf("checkpoint is not JSON: %v", err)
	}
	if ck["seq"].(float64) != 3 || ck["version"].(float64) != 1 || ck["hash"] != lastHash {
		t.Fatalf("unexpected checkpoint: %v", ck)
	}

	code, out, errOut = runCLI(t, "verify", "--log", logPath)
	mustOK(t, code, out, errOut)
	wantOK := "OK: 3 record(s), head " + lastHash + "\n"
	if out != wantOK {
		t.Fatalf("verify output = %q, want %q", out, wantOK)
	}

	code, out, errOut = runCLI(t, "verify", "--log", logPath, "--checkpoint", ckPath, "--public-key", pub, "--json")
	mustOK(t, code, out, errOut)
	var vj verifyJSON
	if err := json.Unmarshal([]byte(out), &vj); err != nil {
		t.Fatalf("verify --json output is not JSON: %v\n%s", err, out)
	}
	if !vj.Valid || vj.Records != 3 || vj.HeadHash != lastHash || len(vj.Errors) != 0 || vj.Errors == nil {
		t.Fatalf("unexpected verify JSON: %+v", vj)
	}

	// Tamper with the actor on line 2.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"actor":"bob"`, `"actor":"mallory"`, 1)
	if tampered == string(raw) {
		t.Fatal("test setup: actor not found in log")
	}
	if err := os.WriteFile(logPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = runCLI(t, "verify", "--log", logPath, "--checkpoint", ckPath)
	if code != 1 {
		t.Fatalf("tampered verify exit code = %d, want 1\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	if !strings.Contains(out, "FAILED: 3 record(s) read") || !strings.Contains(out, "line 2: hash mismatch") {
		t.Fatalf("tampered verify output: %q", out)
	}

	code, out, errOut = runCLI(t, "verify", "--log", logPath, "--json")
	if code != 1 {
		t.Fatalf("tampered verify --json exit code = %d, want 1", code)
	}
	vj = verifyJSON{}
	if err := json.Unmarshal([]byte(out), &vj); err != nil {
		t.Fatalf("verify --json output is not JSON: %v\n%s", err, out)
	}
	if vj.Valid || len(vj.Errors) == 0 {
		t.Fatalf("unexpected JSON for tampered log: %+v", vj)
	}
}

func TestCLIGenkeyErrors(t *testing.T) {
	dir := t.TempDir()
	cases := [][]string{
		{"genkey"},
		{"genkey", "--private", filepath.Join(dir, "p.key")},
		{"genkey", "--public", filepath.Join(dir, "q.key")},
		{"genkey", "--private", filepath.Join(dir, "p.key"), "--public", filepath.Join(dir, "q.key"), "extra"},
	}
	for _, args := range cases {
		code, _, errOut := runCLI(t, args...)
		if code != 2 {
			t.Errorf("%v: exit code = %d, want 2", args, code)
		}
		if errOut == "" {
			t.Errorf("%v: expected an error message on stderr", args)
		}
	}
}

func TestCLIGenkeyRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.key")
	pub := filepath.Join(dir, "pub.key")
	code, out, errOut := runCLI(t, "genkey", "--private", priv, "--public", pub)
	mustOK(t, code, out, errOut)
	before, _ := os.ReadFile(priv)

	code, _, errOut = runCLI(t, "genkey", "--private", priv, "--public", pub)
	if code != 2 {
		t.Fatalf("second genkey exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "refusing to overwrite") {
		t.Fatalf("stderr = %q, want overwrite refusal", errOut)
	}
	after, _ := os.ReadFile(priv)
	if string(before) != string(after) {
		t.Fatal("existing private key was overwritten")
	}
}

func TestCLIAppendErrors(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	cases := [][]string{
		{"append"},
		{"append", "--log", logPath, "--actor", "alice"},
		{"append", "--log", logPath, "--action", "login"},
		{"append", "--actor", "alice", "--action", "login"},
		{"append", "--log", logPath, "--actor", "", "--action", "login"},
		{"append", "--log", logPath, "--actor", "alice", "--action", "login", "extra"},
	}
	for _, args := range cases {
		code, _, errOut := runCLI(t, args...)
		if code != 2 || errOut == "" {
			t.Errorf("%v: code=%d stderr=%q, want code 2 with message", args, code, errOut)
		}
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("log file was created for a rejected append")
	}
}

func TestCLIAppendToCorruptLog(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(logPath, []byte("not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "append", "--log", logPath, "--actor", "alice", "--action", "login")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if out != "" || !strings.Contains(errOut, "refusing to append") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
}

func TestCLICheckpointErrors(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.key")
	pub := filepath.Join(dir, "pub.key")
	code, out, errOut := runCLI(t, "genkey", "--private", priv, "--public", pub)
	mustOK(t, code, out, errOut)
	logPath := filepath.Join(dir, "audit.jsonl")
	ckPath := filepath.Join(dir, "ck.json")

	for _, args := range [][]string{
		{"checkpoint"},
		{"checkpoint", "--log", logPath, "--key", priv},
		{"checkpoint", "--log", logPath, "--out", ckPath},
		{"checkpoint", "--key", priv, "--out", ckPath},
		{"checkpoint", "--log", logPath, "--key", priv, "--out", ckPath, "extra"},
	} {
		code, _, errOut = runCLI(t, args...)
		if code != 2 || errOut == "" {
			t.Errorf("%v: code=%d stderr=%q, want code 2 with message", args, code, errOut)
		}
	}

	// Missing log file is an IO error.
	code, _, errOut = runCLI(t, "checkpoint", "--log", filepath.Join(dir, "missing.jsonl"), "--key", priv, "--out", ckPath)
	if code != 2 || errOut == "" {
		t.Fatalf("missing log: code=%d stderr=%q, want 2", code, errOut)
	}

	// Empty log is refused with exit 1.
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, "checkpoint", "--log", logPath, "--key", priv, "--out", ckPath)
	if code != 1 || !strings.Contains(errOut, "refusing to sign an invalid log") {
		t.Fatalf("empty log: code=%d stderr=%q, want 1 with refusal", code, errOut)
	}
	if _, err := os.Stat(ckPath); !os.IsNotExist(err) {
		t.Fatal("checkpoint file was written for an invalid log")
	}

	// Tampered log is refused with exit 1.
	if err := os.WriteFile(logPath, []byte("{\"seq\":1}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, "checkpoint", "--log", logPath, "--key", priv, "--out", ckPath)
	if code != 1 || !strings.Contains(errOut, "refusing to sign an invalid log") {
		t.Fatalf("tampered log: code=%d stderr=%q, want 1 with refusal", code, errOut)
	}
}

func TestCLIVerifyErrors(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	if _, err := auditlog.Append(logPath, "alice", "login", "", testTime()); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"verify"},
		{"verify", "--log", logPath, "extra"},
		{"verify", "--log", filepath.Join(dir, "missing.jsonl")},
		{"verify", "--log", logPath, "--bogus"},
	} {
		code, _, errOut := runCLI(t, args...)
		if code != 2 || errOut == "" {
			t.Errorf("%v: code=%d stderr=%q, want code 2 with message", args, code, errOut)
		}
	}
}

func TestCLIVerifyCheckpointWrongKey(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	priv1 := filepath.Join(dir, "a.key")
	pub1 := filepath.Join(dir, "a.pub")
	priv2 := filepath.Join(dir, "b.key")
	pub2 := filepath.Join(dir, "b.pub")
	ckPath := filepath.Join(dir, "ck.json")

	code, out, errOut := runCLI(t, "genkey", "--private", priv1, "--public", pub1)
	mustOK(t, code, out, errOut)
	code, out, errOut = runCLI(t, "genkey", "--private", priv2, "--public", pub2)
	mustOK(t, code, out, errOut)
	code, out, errOut = runCLI(t, "append", "--log", logPath, "--actor", "alice", "--action", "login")
	mustOK(t, code, out, errOut)
	code, out, errOut = runCLI(t, "checkpoint", "--log", logPath, "--key", priv1, "--out", ckPath)
	mustOK(t, code, out, errOut)

	code, out, _ = runCLI(t, "verify", "--log", logPath, "--checkpoint", ckPath, "--public-key", pub2)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, out)
	}
	if !strings.Contains(out, "does not match checkpoint public_key") {
		t.Fatalf("output = %q", out)
	}
}

func TestCLIVerifyJSONOnEmptyLog(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, "verify", "--log", logPath, "--json")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	var vj verifyJSON
	if err := json.Unmarshal([]byte(out), &vj); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	if vj.Valid || vj.Records != 0 || vj.HeadHash != "" || len(vj.Errors) != 1 || vj.Errors[0] != "log contains no records" {
		t.Fatalf("unexpected JSON: %+v", vj)
	}
}

func TestCLIAppendOutputMatchesStoredRecord(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	code, out, errOut := runCLI(t, "append", "--log", logPath, "--actor", "alice", "--action", "login", "--details", "first")
	mustOK(t, code, out, errOut)
	var printed auditlog.Record
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &printed); err != nil {
		t.Fatalf("stdout is not a record: %v", err)
	}
	recs, err := auditlog.ReadRecords(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0] != printed {
		t.Fatalf("stored record %+v != printed record %+v", recs, printed)
	}
}
