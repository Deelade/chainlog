// Command chainlog is a tamper-evident audit log CLI backed by the auditlog
// package.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"chainlog/auditlog"
)

const version = "0.1.0"

const usageText = `chainlog - tamper-evident audit log

Usage:
  chainlog <command> [flags]

Commands:
  genkey      generate an Ed25519 key pair
  append      append a record to the log
  checkpoint  sign the current log head as a checkpoint
  verify      verify the hash chain and an optional signed checkpoint
  version     print the version

Run "chainlog <command> --help" for command flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "genkey":
		return cmdGenkey(args[1:], stdout, stderr)
	case "append":
		return cmdAppend(args[1:], stdout, stderr)
	case "checkpoint":
		return cmdCheckpoint(args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintf(stdout, "chainlog %s\n", version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: chainlog %s [flags]\n", name)
		fs.PrintDefaults()
	}
	return fs
}

// parseFlags parses args into fs. It returns -1 on success, otherwise the
// process exit code: 0 for --help, 2 for a flag error.
func parseFlags(fs *flag.FlagSet, args []string) int {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	return -1
}

func cmdGenkey(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("genkey", stderr)
	privPath := fs.String("private", "", "path of the private key file (hex seed)")
	pubPath := fs.String("public", "", "path of the public key file (hex)")
	if code := parseFlags(fs, args); code >= 0 {
		return code
	}
	if fs.NArg() > 0 || *privPath == "" || *pubPath == "" {
		fmt.Fprintln(stderr, "genkey: --private and --public are required")
		return 2
	}
	priv, pub, err := auditlog.GenerateKeyPair()
	if err != nil {
		fmt.Fprintln(stderr, "genkey:", err)
		return 2
	}
	if err := auditlog.SaveKeyPair(*privPath, *pubPath, priv, pub); err != nil {
		fmt.Fprintln(stderr, "genkey:", err)
		return 2
	}
	fmt.Fprintf(stdout, "wrote private key %s\nwrote public key %s\n", *privPath, *pubPath)
	return 0
}

func cmdAppend(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("append", stderr)
	logPath := fs.String("log", "", "path of the log file")
	actor := fs.String("actor", "", "who performed the action")
	action := fs.String("action", "", "what happened")
	details := fs.String("details", "", "free-form details (optional)")
	if code := parseFlags(fs, args); code >= 0 {
		return code
	}
	if fs.NArg() > 0 || *logPath == "" || *actor == "" || *action == "" {
		fmt.Fprintln(stderr, "append: --log, --actor and --action are required")
		return 2
	}
	rec, err := auditlog.Append(*logPath, *actor, *action, *details, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "append:", err)
		return 2
	}
	line, err := json.Marshal(rec)
	if err != nil {
		fmt.Fprintln(stderr, "append:", err)
		return 2
	}
	fmt.Fprintln(stdout, string(line))
	return 0
}

func cmdCheckpoint(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("checkpoint", stderr)
	logPath := fs.String("log", "", "path of the log file")
	keyPath := fs.String("key", "", "path of the Ed25519 private key (hex)")
	outPath := fs.String("out", "", "path of the checkpoint JSON file to write")
	if code := parseFlags(fs, args); code >= 0 {
		return code
	}
	if fs.NArg() > 0 || *logPath == "" || *keyPath == "" || *outPath == "" {
		fmt.Fprintln(stderr, "checkpoint: --log, --key and --out are required")
		return 2
	}
	res, err := auditlog.Verify(auditlog.VerifyOptions{LogPath: *logPath})
	if err != nil {
		fmt.Fprintln(stderr, "checkpoint:", err)
		return 2
	}
	if !res.Valid {
		fmt.Fprintln(stderr, "checkpoint: refusing to sign an invalid log:")
		for _, e := range res.Errors {
			fmt.Fprintln(stderr, "  -", e)
		}
		return 1
	}
	priv, err := auditlog.LoadPrivateKey(*keyPath)
	if err != nil {
		fmt.Fprintln(stderr, "checkpoint: read private key:", err)
		return 2
	}
	records, err := auditlog.ReadRecords(*logPath)
	if err != nil {
		fmt.Fprintln(stderr, "checkpoint:", err)
		return 2
	}
	head := records[len(records)-1]
	ck, err := auditlog.NewCheckpoint(head, priv, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "checkpoint:", err)
		return 2
	}
	data, err := json.MarshalIndent(ck, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "checkpoint:", err)
		return 2
	}
	data = append(data, '\n')
	if err := os.WriteFile(*outPath, data, 0o644); err != nil {
		fmt.Fprintln(stderr, "checkpoint:", err)
		return 2
	}
	fmt.Fprintf(stdout, "checkpoint seq=%d hash=%s written to %s\n", ck.Seq, ck.Hash, *outPath)
	return 0
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify", stderr)
	logPath := fs.String("log", "", "path of the log file")
	cpPath := fs.String("checkpoint", "", "path of a signed checkpoint JSON (optional)")
	pubPath := fs.String("public-key", "", "path of the Ed25519 public key (optional; defaults to the key inside the checkpoint)")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if code := parseFlags(fs, args); code >= 0 {
		return code
	}
	if fs.NArg() > 0 || *logPath == "" {
		fmt.Fprintln(stderr, "verify: --log is required")
		return 2
	}
	res, err := auditlog.Verify(auditlog.VerifyOptions{
		LogPath:        *logPath,
		CheckpointPath: *cpPath,
		PublicKeyPath:  *pubPath,
	})
	if err != nil {
		fmt.Fprintln(stderr, "verify:", err)
		return 2
	}
	if *asJSON {
		out, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, "verify:", err)
			return 2
		}
		fmt.Fprintln(stdout, string(out))
	} else if res.Valid {
		fmt.Fprintf(stdout, "OK: %d record(s), head %s\n", res.Records, res.HeadHash)
	} else {
		fmt.Fprintf(stdout, "FAILED: %d record(s) read, %d error(s):\n", res.Records, len(res.Errors))
		for _, e := range res.Errors {
			fmt.Fprintf(stdout, "  - %s\n", e)
		}
	}
	if !res.Valid {
		return 1
	}
	return 0
}
