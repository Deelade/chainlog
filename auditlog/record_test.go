package auditlog

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func fixedRec() Record {
	rec := Record{
		Seq:      1,
		Time:     "2026-12-19T10:00:00Z",
		Actor:    "alice",
		Action:   "login",
		Details:  "ok",
		PrevHash: GenesisPrevHash,
	}
	rec.Hash = rec.ComputedHash()
	return rec
}

func TestGenesisPrevHashIs64Zeros(t *testing.T) {
	if len(GenesisPrevHash) != 64 {
		t.Fatalf("len(GenesisPrevHash) = %d, want 64", len(GenesisPrevHash))
	}
	if strings.Trim(GenesisPrevHash, "0") != "" {
		t.Fatalf("GenesisPrevHash = %q, want 64 zeros", GenesisPrevHash)
	}
}

// TestComputeHashKnownVector locks the canonical encoding. The expected digest
// was computed independently (Python hashlib) from:
//
//	"1:1\n20:2026-12-19T10:00:00Z\n5:alice\n5:login\n2:ok\n64:000...000\n"
func TestComputeHashKnownVector(t *testing.T) {
	got := ComputeHash(1, "2026-12-19T10:00:00Z", "alice", "login", "ok", GenesisPrevHash)
	want := "063e160e7363a6f54a4c3e714d1c16f88049301a611e9afd87f5565c65f52504"
	if got != want {
		t.Fatalf("ComputeHash = %s, want %s", got, want)
	}
	if len(got) != 64 {
		t.Fatalf("hash length = %d, want 64", len(got))
	}
}

func TestCanonicalBytesExactFormat(t *testing.T) {
	got := string(CanonicalBytes(7, "T", "a", "b", "c", "d"))
	want := "1:7\n1:T\n1:a\n1:b\n1:c\n1:d\n"
	if got != want {
		t.Fatalf("CanonicalBytes = %q, want %q", got, want)
	}
}

func TestCanonicalEncodingIsUnambiguous(t *testing.T) {
	ts := "2026-12-19T10:00:00Z"
	zeros := GenesisPrevHash
	cases := []struct {
		name   string
		a1, x1 string
		a2, x2 string
	}{
		{"actor/action boundary", "ab", "c", "a", "bc"},
		{"action/details boundary", "login", "ok", "log", "inok"},
		{"details with delimiter", "x\n5:y", "", "x", "y"},
		{"details with colon", "x:1:y", "", "x", "1:y"},
	}
	for _, tc := range cases {
		h1 := ComputeHash(1, ts, tc.a1, tc.x1, "d", zeros)
		h2 := ComputeHash(1, ts, tc.a2, tc.x2, "d", zeros)
		if h1 == h2 {
			t.Errorf("%s: %q/%q and %q/%q hash to the same value %s", tc.name, tc.a1, tc.x1, tc.a2, tc.x2, h1)
		}
	}
	// A field that looks like a length prefix must not collide with the real
	// following field.
	h1 := ComputeHash(1, ts, "alice", "login", "3:abc", zeros)
	h2 := ComputeHash(1, ts, "alice", "login", "abc", zeros)
	if h1 == h2 {
		t.Errorf("field containing a fake length prefix collided with a plain field")
	}
}

func TestHashSensitivity(t *testing.T) {
	base := fixedRec()
	cases := []struct {
		name   string
		mutate func(r *Record)
	}{
		{"seq", func(r *Record) { r.Seq = 2 }},
		{"time", func(r *Record) { r.Time = "2026-12-19T10:00:01Z" }},
		{"actor", func(r *Record) { r.Actor = "alice2" }},
		{"action", func(r *Record) { r.Action = "logout" }},
		{"details", func(r *Record) { r.Details = "nope" }},
		{"prev_hash", func(r *Record) { r.PrevHash = strings.Repeat("1", 64) }},
	}
	for _, tc := range cases {
		r := base
		tc.mutate(&r)
		if h := r.ComputedHash(); h == base.Hash {
			t.Errorf("changing %s did not change the hash", tc.name)
		}
	}
}

func TestEncodeParseRoundTrip(t *testing.T) {
	rec := fixedRec()
	line, err := EncodeRecord(rec)
	if err != nil {
		t.Fatalf("EncodeRecord: %v", err)
	}
	if strings.Contains(string(line), "\n") {
		t.Fatalf("encoded record contains a newline: %q", line)
	}
	got, err := ParseRecord(line)
	if err != nil {
		t.Fatalf("ParseRecord: %v", err)
	}
	if !reflect.DeepEqual(got, rec) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, rec)
	}
}

func TestParseRecordAllowsEmptyDetails(t *testing.T) {
	rec := fixedRec()
	rec.Details = ""
	rec.Hash = rec.ComputedHash()
	line, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseRecord(line)
	if err != nil {
		t.Fatalf("ParseRecord: %v", err)
	}
	if got.Details != "" {
		t.Fatalf("details = %q, want empty", got.Details)
	}
}

func TestParseRecordRejectsUnknownField(t *testing.T) {
	line, err := json.Marshal(fixedRec())
	if err != nil {
		t.Fatal(err)
	}
	tampered := string(line[:len(line)-1]) + `,"note":"x"}`
	if _, err := ParseRecord([]byte(tampered)); err == nil {
		t.Fatal("ParseRecord accepted an unknown field")
	} else if !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("error = %v, want mention of unknown field", err)
	}
}

func TestParseRecordRejectsTrailingData(t *testing.T) {
	line, err := json.Marshal(fixedRec())
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{" {}", " 1", "\n{}"} {
		if _, err := ParseRecord(append(append([]byte{}, line...), suffix...)); err == nil {
			t.Errorf("ParseRecord accepted trailing data %q", suffix)
		}
	}
}

func TestParseRecordRejectsInvalidFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(r *Record)
		want   string
	}{
		{"seq zero", func(r *Record) { r.Seq = 0 }, "seq must be >= 1"},
		{"seq negative", func(r *Record) { r.Seq = -3 }, "seq must be >= 1"},
		{"missing time", func(r *Record) { r.Time = "" }, "time is empty"},
		{"non UTC time", func(r *Record) { r.Time = "2026-12-19T10:00:00+01:00" }, "time must be UTC"},
		{"bad time", func(r *Record) { r.Time = "yesterday" }, "time is not RFC3339"},
		{"missing actor", func(r *Record) { r.Actor = "" }, "actor is empty"},
		{"missing action", func(r *Record) { r.Action = "" }, "action is empty"},
		{"short prev_hash", func(r *Record) { r.PrevHash = "abcd" }, "prev_hash must be 64"},
		{"uppercase prev_hash", func(r *Record) { r.PrevHash = strings.Repeat("A", 64) }, "prev_hash must be 64"},
		{"non hex hash", func(r *Record) { r.Hash = strings.Repeat("z", 64) }, "hash must be 64"},
		{"short hash", func(r *Record) { r.Hash = "deadbeef" }, "hash must be 64"},
	}
	for _, tc := range cases {
		r := fixedRec()
		tc.mutate(&r)
		line, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseRecord(line)
		if err == nil {
			t.Errorf("%s: ParseRecord accepted an invalid record", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestParseRecordRejectsMalformedJSON(t *testing.T) {
	for _, line := range []string{"", "not json", "{", `{"seq":1}`, `[]`, `null`} {
		if _, err := ParseRecord([]byte(line)); err == nil {
			t.Errorf("ParseRecord(%q) succeeded, want error", line)
		}
	}
}

func TestEncodeRecordValidates(t *testing.T) {
	r := fixedRec()
	r.Actor = ""
	if _, err := EncodeRecord(r); err == nil {
		t.Fatal("EncodeRecord accepted a record with an empty actor")
	}
}

func TestIsHex64(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{strings.Repeat("0", 64), true},
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true},
		{strings.Repeat("a", 63), false},
		{strings.Repeat("a", 65), false},
		{strings.Repeat("A", 64), false},
		{strings.Repeat("g", 64), false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsHex64(tc.in); got != tc.want {
			t.Errorf("IsHex64(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestValidateDoesNotCheckHashValue(t *testing.T) {
	r := fixedRec()
	r.Hash = strings.Repeat("0", 64)
	if err := r.Validate(); err != nil {
		t.Fatalf("Validate rejected a structurally valid record: %v", err)
	}
	if r.Hash == r.ComputedHash() {
		t.Fatal("test setup is wrong: hash should not match")
	}
}
