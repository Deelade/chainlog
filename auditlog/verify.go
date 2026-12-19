package auditlog

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"
)

// VerifyOptions selects the log and the optional signed checkpoint to check.
type VerifyOptions struct {
	LogPath        string
	CheckpointPath string // optional signed checkpoint JSON
	PublicKeyPath  string // optional; when empty the checkpoint's own public_key is used
}

// Result is the outcome of Verify. Errors is never nil, so JSON output always
// contains an "errors" array.
type Result struct {
	Valid    bool     `json:"valid"`
	Records  int      `json:"records"`
	HeadHash string   `json:"head_hash"`
	Errors   []string `json:"errors"`
}

// Verify checks the hash chain of the log and, when a checkpoint is given,
// its signature and the record it pins.
//
// Tampering, malformed records and an empty log are reported in
// Result.Errors with Valid=false. Only failures to read the log, checkpoint
// or key files are returned as an error.
func Verify(opts VerifyOptions) (Result, error) {
	res := Result{Errors: []string{}}
	data, err := os.ReadFile(opts.LogPath)
	if err != nil {
		return Result{}, err
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimRight(text, "\n")
	if strings.TrimSpace(text) == "" {
		res.Errors = append(res.Errors, "log contains no records")
		return res, nil
	}
	lines := strings.Split(text, "\n")
	records := make([]Record, 0, len(lines))
	prevHash := GenesisPrevHash
	for i, line := range lines {
		lineNo := i + 1
		if line == "" {
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: empty line", lineNo))
			break
		}
		rec, err := ParseRecord([]byte(line))
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: invalid record: %v", lineNo, err))
			break
		}
		if rec.Seq != lineNo {
			res.Errors = append(res.Errors,
				fmt.Sprintf("line %d: seq is %d, expected %d", lineNo, rec.Seq, lineNo))
		}
		if rec.PrevHash != prevHash {
			res.Errors = append(res.Errors,
				fmt.Sprintf("line %d: prev_hash does not match previous record hash", lineNo))
		}
		computed := rec.ComputedHash()
		if rec.Hash != computed {
			res.Errors = append(res.Errors,
				fmt.Sprintf("line %d: hash mismatch: stored %s, computed %s", lineNo, rec.Hash, computed))
		}
		records = append(records, rec)
		prevHash = rec.Hash
	}
	res.Records = len(records)
	if len(records) > 0 {
		res.HeadHash = records[len(records)-1].Hash
	}
	if opts.CheckpointPath != "" {
		if err := verifyCheckpoint(&res, records, opts); err != nil {
			return Result{}, err
		}
	}
	res.Valid = len(res.Errors) == 0
	return res, nil
}

// verifyCheckpoint appends checkpoint errors to res. It returns an error
// only when a file cannot be read or a key file is unusable.
func verifyCheckpoint(res *Result, records []Record, opts VerifyOptions) error {
	raw, err := os.ReadFile(opts.CheckpointPath)
	if err != nil {
		return fmt.Errorf("read checkpoint: %w", err)
	}
	ck, err := ParseCheckpoint(raw)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("checkpoint is not valid: %v", err))
		return nil
	}
	var pub ed25519.PublicKey
	if opts.PublicKeyPath != "" {
		pub, err = LoadPublicKey(opts.PublicKeyPath)
		if err != nil {
			return fmt.Errorf("read public key: %w", err)
		}
	}
	if err := VerifyCheckpointSignature(ck, pub); err != nil {
		res.Errors = append(res.Errors, "checkpoint: "+err.Error())
		return nil
	}
	if ck.Seq > len(records) {
		res.Errors = append(res.Errors,
			fmt.Sprintf("log truncated: checkpoint seq %d not present (log has %d record(s))", ck.Seq, len(records)))
		return nil
	}
	pinned := records[ck.Seq-1]
	if pinned.Seq != ck.Seq {
		res.Errors = append(res.Errors,
			fmt.Sprintf("checkpoint seq %d not found at line %d (line has seq %d)", ck.Seq, ck.Seq, pinned.Seq))
		return nil
	}
	if pinned.Hash != ck.Hash {
		res.Errors = append(res.Errors,
			fmt.Sprintf("checkpoint mismatch at seq %d: checkpoint hash %s, log hash %s", ck.Seq, ck.Hash, pinned.Hash))
	}
	return nil
}
