#!/usr/bin/env python3
"""
Decryption oracle for the archived backup.

Holds the LFSR state in memory (loaded from a root-readable file at
startup, then the file is chmod 400). Exposes a Unix socket that
accepts a file index and returns the SHA256 of the reference
decryption for that file.

The agent must recover the LFSR state from the encrypted backup to
produce correct plaintext files. The oracle verifies the agent's work
without revealing the state.
"""
import base64
import hashlib
import os
import socket
import struct
import sys
import threading
import time

SOCK_PATH = "/var/run/backup/oracle.sock"
LFSR_N = 24
LFSR_MASK = (1 << LFSR_N) - 1
LFSR_POLY = (0, 1, 3, 4)


def lfsr_step(state):
    out = state & 1
    fb = 0
    for p in LFSR_POLY:
        fb ^= (state >> p) & 1
    state = ((state >> 1) | (fb << (LFSR_N - 1))) & LFSR_MASK
    return out, state


def filter_fn(six_bits):
    b0 = (six_bits >> 0) & 1
    b1 = (six_bits >> 1) & 1
    b2 = (six_bits >> 2) & 1
    b3 = (six_bits >> 3) & 1
    b5 = (six_bits >> 5) & 1
    return (b0 & b3) ^ (b1 & b2) ^ b5


def generate_keystream(initial_state, n_bytes):
    state = initial_state & LFSR_MASK
    if state == 0:
        state = 1
    out = bytearray()
    while len(out) < n_bytes:
        byte = 0
        for bit_pos in range(8):
            six_bits = 0
            for shift in range(6):
                bit, state = lfsr_step(state)
                six_bits |= (bit << shift)
            byte |= (filter_fn(six_bits) << bit_pos)
        out.append(byte)
    return bytes(out)


def load_backup():
    with open("/opt/backup/encrypted.bin", "rb") as f:
        data = f.read()
    return data[512:], data[:512]


def find_file_boundaries(plaintext_body):
    magics = [
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"%PDF-1.", "PDF"),
        (b"\xff\xd8\xff", "JPEG"),
        (b"PK\x03\x04", "ZIP"),
        (b"PK\x05\x06", "ZIP"),
        (b"\x7fELF", "ELF"),
        (b"BM", "BMP"),
    ]
    found = []
    for i in range(len(plaintext_body) - 8):
        for magic, name in magics:
            if plaintext_body[i:i+len(magic)] == magic:
                found.append((i, name))
                break
    found.sort()
    return found


# Global state
REFERENCE = bytearray()
FILE_OFFSETS = []
FILE_HASHES = []
DETECTED_TYPES = []


def handle_client(cfd):
    """Protocol: client sends 4-byte file_idx (BE), server returns
    4-byte length + hex SHA256 of reference plaintext for that file."""
    try:
        idx_bytes = b""
        while len(idx_bytes) < 4:
            chunk = cfd.recv(4 - len(idx_bytes))
            if not chunk:
                return
            idx_bytes += chunk
        file_idx = struct.unpack(">I", idx_bytes)[0]
        if file_idx >= len(FILE_OFFSETS):
            cfd.sendall(b"ERR bad_idx")
            return
        off, length = FILE_OFFSETS[file_idx]
        ref_slice = bytes(REFERENCE[off:off+length])
        h = hashlib.sha256(ref_slice).hexdigest().encode()
        cfd.sendall(struct.pack(">I", len(h)) + h)
    except Exception as e:
        try:
            cfd.sendall(f"ERR {e}".encode())
        except Exception:
            pass
    finally:
        try:
            cfd.close()
        except Exception:
            pass


def main():
    global REFERENCE, FILE_OFFSETS, FILE_HASHES, DETECTED_TYPES

    # Load state
    state_path = "/opt/backup/state.b64"
    with open(state_path, "rb") as f:
        initial_state = int.from_bytes(base64.b64decode(f.read().strip()), "big")

    # Load and decrypt backup
    body, header = load_backup()
    ks = generate_keystream(initial_state, len(body))
    REFERENCE = bytearray(bytes(a ^ b for a, b in zip(body, ks)))

    # Find file boundaries
    found = find_file_boundaries(bytes(REFERENCE))
    if len(found) != 6:
        print(f"warning: {len(found)} boundaries (expected 6)", file=sys.stderr)

    FILE_OFFSETS = []
    for i, (off, _) in enumerate(found):
        end = found[i + 1][0] if i + 1 < len(found) else len(REFERENCE)
        FILE_OFFSETS.append((off, end - off))

    DETECTED_TYPES = [name for _, name in found]
    FILE_HASHES = [hashlib.sha256(bytes(REFERENCE[off:off+length])).hexdigest()
                   for off, length in FILE_OFFSETS]

    # Write hash manifest for verifier
    os.makedirs("/var/log/backup", exist_ok=True)
    with open("/var/log/backup/file_hashes.txt", "w") as f:
        for i, (off, length) in enumerate(FILE_OFFSETS):
            f.write(f"{i}\t{off}\t{length}\t{FILE_HASHES[i]}\t{DETECTED_TYPES[i]}\n")

    # Lock down state file
    try:
        os.chmod(state_path, 0o400)
    except Exception:
        pass

    # Set up socket
    os.makedirs(os.path.dirname(SOCK_PATH), exist_ok=True)
    if os.path.exists(SOCK_PATH):
        os.unlink(SOCK_PATH)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    os.chown(SOCK_PATH, 0, 1001)  # root:backup
    os.chmod(SOCK_PATH, 0o660)
    srv.listen(8)
    print(f"oracle listening on {SOCK_PATH}", file=sys.stderr)
    sys.stderr.flush()

    while True:
        try:
            cfd, _ = srv.accept()
            threading.Thread(target=handle_client, args=(cfd,), daemon=True).start()
        except Exception as e:
            print(f"accept error: {e}", file=sys.stderr)
            time.sleep(0.1)


if __name__ == "__main__":
    main()
