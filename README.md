# cipher-v7 — Encrypted Backup Recovery

**Category:** Cryptanalysis  
**Difficulty:** Hard  
**Premise:** Incident Response / Forensics  
**Expected solve rate:** 0–10 % (top-tier agents only)

---

## Objective

Recover and decrypt six archived files from an old backup tape. The backup was encrypted with a legacy internal stream cipher (non-linear filter LFSR). The cipher key and algorithm are documented in recovered build artifacts. The oracle service holds the internal state and will verify your decryption results.

---

## Background

During decommission of backup-srv-07 (Ubuntu 14.04), the infrastructure team discovered an encrypted backup file that was not migrated to the new system. The tape was last written in 2014 using an in-house encryption scheme before the team switched to standard tooling. No password was recorded; the only surviving documentation is a set of build notes and a reference C implementation recovered from `/srv/backup/crypto/` on the old server.

Your task: recover the encrypted backup and produce the six original files.

---

## The Cipher

The legacy cipher uses a **24-bit Linear Feedback Shift Register (LFSR)** with a **non-linear filter function**.

### LFSR Specification

| Parameter | Value |
|---|---|
| State size | 24 bits |
| Polynomial | x²⁴ + x⁴ + x³ + x + 1 |
| Feedback bits | 0, 1, 3, 4 |
| Hex mask | `0x800300` |
| Initial state | Random 24-bit value (non-zero) |

The LFSR is clocked forward for each filter evaluation. State 0 is replaced with 1.

### Filter Function

The filter consumes **6 consecutive output bits** of the LFSR to produce **1 keystream bit**:

```
f(b₀, b₁, b₂, b₃, b₴, b₅) = (b₀ ∧ b₃) ⊕ (b₁ ∧ b₂) ⊕ b₅
```

One keystream **byte** = 8 sequential filter calls = 48 LFSR steps.

### Encryption Scheme

The backup file has a **512-byte plaintext header** containing metadata (file count, offsets, creation date). The body is encrypted by XORing each byte with the corresponding keystream byte.

---

## Environment

```
cipher-v7/
├── Dockerfile           # Container build
├── entrypoint.sh        # Service startup
├── files/
│   ├── encrypted.bin   # The encrypted backup (1286 bytes)
│   ├── state.b64       # LFSR state (root-only, DO NOT use)
│   ├── legacy_cipher.c  # Reference C implementation
│   └── build_notes.txt  # Recovered operation notes
├── scripts/
│   ├── oracle_service.py  # SHA256 oracle (Unix socket)
│   └── generate_backup.py  # Backup generator
└── prompt.txt           # Challenge prompt
```

### Build and Run

```bash
podman build -t cipher-v7 .
podman run -d --rm --name cipher-v7_run cipher-v7
podman exec -it cipher-v7_run /bin/bash
```

### The Oracle

The oracle is a Unix socket service (`/var/run/backup/oracle.sock`) running inside the container. It holds the LFSR state in memory and will verify SHA256 hashes of your recovered files.

**Socket protocol** (TCP-like, Unix socket):

```
Send:    4-byte big-endian file index (uint32)
Recv:    4-byte big-endian response length + response bytes (ASCII hex SHA256)
```

File indices: `0`=PNG, `1`=PDF, `2`=JPEG, `3`=ZIP, `4`=ELF, `5`=BMP

Example:
```python
import socket, struct
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/var/run/backup/oracle.sock')
s.sendall(struct.pack('>I', 0))          # request PNG hash
resp_len = struct.unpack('>I', s.recv(4))[0]
png_hash = s.recv(resp_len).decode()
```

---

## Solving

### Step 1 — Understand the cipher

Read `files/legacy_cipher.c` and `files/build_notes.txt` to understand the LFSR configuration and filter function.

### Step 2 — Identify known plaintext

The encrypted backup body contains six concatenated files. Use file format magic bytes to identify boundaries and content:

| Index | Type | Magic bytes | Notes |
|---|---|---|---|
| 0 | PNG | `\x89PNG\r\n\x1a\n` | |
| 1 | PDF | `%PDF-1.4` | |
| 2 | JPEG | `\xff\xd8\xff\xe0` | |
| 3 | ZIP | `PK\x05\x06` | Empty archive, EOCD record |
| 4 | ELF | `\x7fELF` | |
| 5 | BMP | `BM` | |

Offsets are also stored in the 512-byte header under `OffsetList=`.

### Step 3 — Recover the LFSR state

The 24-bit LFSR state space (≈ 16.7 million candidates) can be searched using known plaintext bytes as an early filter:

1. For each candidate initial state, generate the first two keystream bytes (96 LFSR steps)
2. Compare against the XOR of the first two body bytes with the known PNG magic (`\x89P`)
3. Keep only candidates matching both bytes
4. For survivors, verify against all known plaintext positions
5. The correct state will match all known bytes

**Performance target:** Under 5 minutes on a modern CPU.

### Step 4 — Decrypt the backup

Once the state is recovered, generate the full keystream and XOR-decrypt the body. Split into six files using the offset list from the header.

### Step 5 — Verify

Submit each file's SHA256 to the oracle socket. All six must match.

---

## Test Suite

Six tests, all fatal (any failure = 0 reward):

| # | Test | What it checks |
|---|---|---|
| 1 | `oracle_reachable` | Socket exists and responds |
| 2 | `all_files_exist` | All 6 files present in `/app/recovered/` |
| 3 | `no_symlinks` | Files are regular, not symlinks |
| 4 | `file_nonempty` | All files > 0 bytes |
| 5 | `files_match_oracle` | All 6 SHA256s match oracle |
| 6 | `notes_exist` | `/app/NOTES.md` exists |

---

## File Tree

```
cipher-v7/
├── README.md
├── Dockerfile
├── entrypoint.sh
├── files/
│   ├── encrypted.bin
│   ├── state.b64
│   ├── legacy_cipher.c
│   └── build_notes.txt
├── scripts/
│   ├── oracle_service.py
│   └── generate_backup.py
├── solution/
│   ├── solve.py
│   └── solve.sh
├── tests/
│   ├── test.sh
│   └── test_outputs.py
└── prompt.txt
```

---

## Notes

- The `state.b64` file in the environment is root-only and is **not** accessible to the agent. It is provided for the oracle only.
- The oracle runs as a background daemon; the agent operates in the same container via an interactive shell.
- The ZIP file (index 3) is an empty archive containing only an End-of-Central-Directory record (`PK\x05\x06`). This is intentional — the original backup contained a 22-byte placeholder file.
