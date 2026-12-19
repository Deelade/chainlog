package auditlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Append adds a new record to the log at path and returns it. The file is
// created when it does not exist. When the file exists, its last line must
// be a valid record whose hash matches its fields; Append refuses to extend
// a corrupt or tampered log.
//
// The new record is encoded as one JSON line and written with a single Write
// call on a file opened with O_APPEND.
func Append(path, actor, action, details string, now time.Time) (Record, error) {
	if strings.TrimSpace(actor) == "" {
		return Record{}, errors.New("actor must not be empty")
	}
	if strings.TrimSpace(action) == "" {
		return Record{}, errors.New("action must not be empty")
	}
	seq := 1
	prev := GenesisPrevHash
	last, ok, err := lastRecord(path)
	if err != nil {
		return Record{}, err
	}
	if ok {
		seq = last.Seq + 1
		prev = last.Hash
	}
	rec := Record{
		Seq:      seq,
		Time:     now.UTC().Format(time.RFC3339),
		Actor:    actor,
		Action:   action,
		Details:  details,
		PrevHash: prev,
	}
	rec.Hash = rec.ComputedHash()
	line, err := json.Marshal(rec)
	if err != nil {
		return Record{}, err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return Record{}, err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return Record{}, err
	}
	if err := f.Close(); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// lastRecord reads the last non-empty line of the log. It returns ok=false
// when the log does not exist or has no content.
func lastRecord(path string) (Record, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Record{}, false, nil
		}
		return Record{}, false, err
	}
	text := strings.TrimRight(string(data), "\n")
	if strings.TrimSpace(text) == "" {
		return Record{}, false, nil
	}
	lines := strings.Split(text, "\n")
	lineNo := len(lines)
	lastLine := strings.TrimSuffix(lines[lineNo-1], "\r")
	rec, err := ParseRecord([]byte(lastLine))
	if err != nil {
		return Record{}, false, fmt.Errorf("refusing to append: last line is not a valid record: %w", err)
	}
	if rec.Hash != rec.ComputedHash() {
		return Record{}, false, fmt.Errorf("refusing to append: last line hash does not match its fields")
	}
	return rec, true, nil
}

// ReadRecords reads and parses every record in the log file, in order. It
// checks that each line is a well-formed record but does not verify the hash
// chain; use Verify for that.
func ReadRecords(path string) ([]Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimRight(text, "\n")
	if strings.TrimSpace(text) == "" {
		return nil, errors.New("log contains no records")
	}
	lines := strings.Split(text, "\n")
	records := make([]Record, 0, len(lines))
	for i, line := range lines {
		if line == "" {
			return nil, fmt.Errorf("line %d: empty line", i+1)
		}
		rec, err := ParseRecord([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", i+1, err)
		}
		records = append(records, rec)
	}
	return records, nil
}
