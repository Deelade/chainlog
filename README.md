# chainlog

Tamper-evident audit log in Go: hash-chained JSON Lines records plus Ed25519-signed checkpoints, with a small CLI and a library. Standard library only, no external dependencies.

If someone edits, deletes or reorders a record, `chainlog verify` reports the first bad line and exits with code 1. A signed checkpoint also detects truncation and a forked log that was rebuilt from scratch.

## How it works

**Records.** Each line of the log is one JSON object:

```json
{"seq":1,"time":"2026-12-19T23:20:55Z","actor":"alice","action":"login","details":"from 10.0.0.5","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","hash":"e2388f113f8cc928323ba41003e37534ffa77340e7b6d8d05f94d1c6f8683281"}
```

- `seq` starts at 1 and counts up by one.
- `prev_hash` is the `hash` of the previous record; record 1 uses 64 zeros.
- `hash` is the SHA-256 of a length-prefixed encoding of `seq`, `time`, `actor`, `action`, `details` and `prev_hash`, in that order. Each field is written as `<byte length>:<value>\n`, so field boundaries cannot be shifted (`actor="ab"` + `action="c"` hashes differently from `actor="a"` + `action="bc"`).

Changing any field changes that record's hash and breaks the `prev_hash` link of the next record. Deleting a middle record leaves a `seq` gap and a broken link. Reordering records breaks both.

**Checkpoints.** `chainlog checkpoint` signs the current head `(seq, hash)` with an Ed25519 key:

```
signature = Ed25519.Sign(priv, "chainlog-checkpoint-v1\n<seq>\n<hash>")
```

The checkpoint JSON stores `version`, `seq`, `hash`, `signed_at`, `public_key` and `signature`. `verify` checks the signature, finds record `seq` in the log, and compares its hash with the signed hash. A shorter log means truncation. A different record at the same `seq` means a fork.

## Threat model

Detects:

- Edited fields in any record (actor, action, details, time, seq).
- Edited hashes, `prev_hash` links, or extra JSON fields in a record.
- Removed middle records, reordered records, appended records after tampering.
- Truncated logs and forks, when a signed checkpoint is available.
- Tampered checkpoints, wrong signing keys, and public keys that do not match the checkpoint.

Does not protect against:

- **Reading the log.** Records are stored in plain text. The chain does not encrypt or hide anything.
- **A stolen signing key.** Whoever holds the private key can sign a new fork. Keep `priv.key` offline or in a secret store, and publish `pub.key` where it cannot be replaced.
- **Removing records from the end with no checkpoint.** Without a checkpoint, a prefix of a valid log is still a valid log. Take checkpoints regularly and store them outside the log's location.
- **Rewriting the whole log with a new key.** Verification with a trusted `--public-key` prevents this; verification with only the checkpoint's embedded key trusts whatever key the checkpoint carries.

## Build

```sh
go build -o chainlog ./cmd/chainlog
```

Requires Go 1.22 or newer (tested with Go 1.27.5 on linux/amd64).

## CLI usage

```
chainlog genkey     --private priv.key --public pub.key
chainlog append     --log audit.jsonl --actor alice --action login --details "from 10.0.0.5"
chainlog checkpoint --log audit.jsonl --key priv.key --out checkpoint.json
chainlog verify     --log audit.jsonl [--checkpoint checkpoint.json] [--public-key pub.key] [--json]
chainlog version
```

`genkey` writes a hex-encoded Ed25519 seed to the private key file (mode 0600) and the hex public key to the public key file. It refuses to overwrite existing files.

Exit codes for `verify`: `0` valid, `1` invalid or tampered, `2` usage or file error. `checkpoint` exits `1` and refuses to sign when the log does not verify.

### Demo

Output captured from a real run (paths shortened to file names):

```
$ chainlog version
chainlog 0.1.0
$ chainlog genkey --private priv.key --public pub.key
wrote private key priv.key
wrote public key pub.key
$ chainlog append --log audit.jsonl --actor alice --action login --details "from 10.0.0.5"
{"seq":1,"time":"2026-12-19T23:20:55Z","actor":"alice","action":"login","details":"from 10.0.0.5","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","hash":"e2388f113f8cc928323ba41003e37534ffa77340e7b6d8d05f94d1c6f8683281"}
$ chainlog append --log audit.jsonl --actor bob --action deploy --details "release v1"
{"seq":2,"time":"2026-12-19T23:20:55Z","actor":"bob","action":"deploy","details":"release v1","prev_hash":"e2388f113f8cc928323ba41003e37534ffa77340e7b6d8d05f94d1c6f8683281","hash":"0d61add97e20a357966b8af474a9fe2bc4f82eaeb25e8055ca8d598f4b4daf6c"}
$ chainlog append --log audit.jsonl --actor alice --action logout
{"seq":3,"time":"2026-12-19T23:20:55Z","actor":"alice","action":"logout","details":"","prev_hash":"0d61add97e20a357966b8af474a9fe2bc4f82eaeb25e8055ca8d598f4b4daf6c","hash":"dfc4d542bd5734da69976d88ea3e2d58244356113a743fe0e4448a578c765069"}
$ chainlog checkpoint --log audit.jsonl --key priv.key --out checkpoint.json
checkpoint seq=3 hash=dfc4d542bd5734da69976d88ea3e2d58244356113a743fe0e4448a578c765069 written to checkpoint.json
$ chainlog verify --log audit.jsonl --checkpoint checkpoint.json --public-key pub.key
OK: 3 record(s), head dfc4d542bd5734da69976d88ea3e2d58244356113a743fe0e4448a578c765069
$ chainlog verify --log audit.jsonl --checkpoint checkpoint.json --json
{
  "valid": true,
  "records": 3,
  "head_hash": "dfc4d542bd5734da69976d88ea3e2d58244356113a743fe0e4448a578c765069",
  "errors": []
}
```

After changing `"actor":"bob"` to `"actor":"mallory"` on line 2:

```
$ chainlog verify --log audit.jsonl --checkpoint checkpoint.json
FAILED: 3 record(s) read, 1 error(s):
  - line 2: hash mismatch: stored 0d61add97e20a357966b8af474a9fe2bc4f82eaeb25e8055ca8d598f4b4daf6c, computed 26641370ead1c93348c85ad81a70c49c9715def06ba647ca5a3e43d94d3c06aa
$ echo $?
1
```

After deleting the last line (truncation) while keeping the checkpoint from seq 3:

```
$ chainlog verify --log audit.jsonl --checkpoint checkpoint.json
FAILED: 2 record(s) read, 1 error(s):
  - log truncated: checkpoint seq 3 not present (log has 2 record(s))
$ echo $?
1
```

## Library example

```go
package main

import (
	"fmt"
	"time"

	"chainlog/auditlog"
)

func main() {
	rec, err := auditlog.Append("audit.jsonl", "alice", "login", "from 10.0.0.5", time.Now())
	if err != nil {
		panic(err)
	}
	fmt.Println(rec.Seq, rec.Hash)

	priv, err := auditlog.LoadPrivateKey("priv.key")
	if err != nil {
		panic(err)
	}
	ck, err := auditlog.NewCheckpoint(rec, priv, time.Now())
	if err != nil {
		panic(err)
	}

	res, err := auditlog.Verify(auditlog.VerifyOptions{
		LogPath:        "audit.jsonl",
		CheckpointPath: "checkpoint.json", // written with json.Marshal(ck)
		PublicKeyPath:  "pub.key",
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(res.Valid, res.Records, res.Errors)
	_ = ck
}
```

Key functions: `Append`, `ReadRecords`, `ParseRecord`, `GenerateKeyPair`, `SaveKeyPair`, `LoadPrivateKey`, `LoadPublicKey`, `NewCheckpoint`, `ParseCheckpoint`, `VerifyCheckpointSignature`, `Verify`.

## Tests

```sh
go vet ./...
go test -race ./...
```

73 test functions (90 including subtests): rule-level cases for every tamper scenario, checkpoint valid / wrong key / truncated / fork / tampered signature / corrupt JSON, key handling, canonical hash boundary shifts and CLI exit codes. Statement coverage: 93.1% for `auditlog`, 84.8% for `cmd/chainlog`.

## Limitations

- Appends are not locked across processes; two concurrent writers can race on the last record. Use one writer per log, then verify.
- Timestamps have one-second resolution and come from the local clock.
- Verification reads the whole log into memory; very large logs are not streamed.
- The chain stores no private data by itself; do not put secrets in `details`.
- This is a small, auditable tool, not a replacement for a write-once storage backend or a full SIEM.
