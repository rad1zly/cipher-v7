#!/usr/bin/env python3
"""
Reference solver: recover the LFSR state from the encrypted backup.

Uses numpy vectorized brute force over 2^24 LFSR states.
Tracks original states through the filtering process.
"""
import hashlib
import os
import socket
import struct
import sys
import time
import numpy as np

LFSR_N = 24
LFSR_MASK = (1 << LFSR_N) - 1


def lfsr_step_vec(states):
    outputs = states & 1
    fb = ((states >> 0) ^ (states >> 1) ^ (states >> 3) ^ (states >> 4)) & 1
    new_states = ((states >> 1) | (fb.astype(np.uint32) << 23)) & LFSR_MASK
    return outputs, new_states


def filter6_vec(six_bits):
    b0 = six_bits & 1
    b1 = (six_bits >> 1) & 1
    b2 = (six_bits >> 2) & 1
    b3 = (six_bits >> 3) & 1
    b5 = (six_bits >> 5) & 1
    return (b0 & b3) ^ (b1 & b2) ^ b5


def generate_byte_vec(states):
    byte_vals = np.zeros(len(states), dtype=np.uint8)
    for bit_pos in range(8):
        six_bits = np.zeros(len(states), dtype=np.uint32)
        for shift in range(6):
            outputs, states = lfsr_step_vec(states)
            six_bits |= (outputs.astype(np.uint32) << shift)
        byte_vals |= (filter6_vec(six_bits).astype(np.uint8) << bit_pos)
    return byte_vals, states


def generate_keystream_single(initial_state, n_bytes):
    state = initial_state & LFSR_MASK
    if state == 0:
        state = 1
    out = bytearray()
    while len(out) < n_bytes:
        byte = 0
        for bit_pos in range(8):
            six_bits = 0
            for shift in range(6):
                bit = state & 1
                fb = ((state >> 0) ^ (state >> 1) ^ (state >> 3) ^ (state >> 4)) & 1
                state = ((state >> 1) | (fb << 23)) & LFSR_MASK
                six_bits |= (bit << shift)
            byte |= (((six_bits & 1) & ((six_bits >> 3) & 1)) ^
                     (((six_bits >> 1) & 1) & ((six_bits >> 2) & 1)) ^
                     ((six_bits >> 5) & 1)) << bit_pos
        out.append(byte)
    return bytes(out)


def load_backup():
    with open("/opt/backup/encrypted.bin", "rb") as f:
        data = f.read()
    return data[512:], data[:512]


def query_oracle(file_idx):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect("/var/run/backup/oracle.sock")
    s.sendall(struct.pack(">I", file_idx))
    resp_len = struct.unpack(">I", s.recv(4))[0]
    resp = s.recv(resp_len)
    s.close()
    return resp.decode()


def main():
    t0 = time.time()
    body, header = load_backup()
    body_len = len(body)
    print(f"body_len: {body_len}")

    text = header.decode("latin-1")
    offset_list = []
    for line in text.splitlines():
        if line.startswith("OffsetList="):
            offset_list = [int(h, 16) for h in line.split("=", 1)[1].split(",")]
    print(f"offsets: {offset_list}")

    known_pt = [
        (offset_list[0], b"\x89PNG\r\n\x1a\n"),
        (offset_list[1], b"%PDF-1.4"),
        (offset_list[2], b"\xff\xd8\xff\xe0"),
        (offset_list[3], b"PK\x05\x06"),
        (offset_list[4], b"\x7fELF"),
        (offset_list[5], b"BM"),
    ]

    ks_at_pos = {}
    for off, pt in known_pt:
        for j, b in enumerate(pt):
            ks_at_pos[off + j] = body[off + j] ^ b

    target_ks0 = body[0] ^ 0x89
    target_ks1 = body[1] ^ 0x50
    print(f"target keystream[0] = {target_ks0:#04x}, [1] = {target_ks1:#04x}")

    N = 1 << LFSR_N
    CHUNK = 1 << 20
    print(f"vectorized brute force: {N} states...")

    found_state = None

    for chunk_start in range(1, N + 1, CHUNK):
        chunk_end = min(chunk_start + CHUNK, N + 1)
        pct = chunk_start / N * 100

        # Track original states
        orig_states = np.arange(chunk_start, chunk_end, dtype=np.uint32)
        states = orig_states.copy()

        # Check byte 0
        byte0, states = generate_byte_vec(states)
        mask0 = byte0 == target_ks0
        if np.sum(mask0) == 0:
            continue

        # Track original states for survivors
        orig_surv = orig_states[mask0]

        # Check byte 1
        states_surv = states[mask0]
        byte1, states_surv = generate_byte_vec(states_surv)
        mask1 = byte1 == target_ks1
        if np.sum(mask1) == 0:
            continue

        # Get ORIGINAL states for 2-byte survivors
        orig_candidates = orig_surv[mask1]
        elapsed = time.time() - t0
        print(f"  chunk {pct:.0f}%: {np.sum(mask0)} -> {np.sum(mask1)} survivors ({elapsed:.1f}s)")

        # Verify each candidate using ORIGINAL state
        for state_int in orig_candidates:
            state_int = int(state_int)
            max_pos = max(ks_at_pos.keys())
            ks = generate_keystream_single(state_int, max_pos + 1)
            if all(ks[pos] == expected for pos, expected in ks_at_pos.items()):
                found_state = state_int
                elapsed = time.time() - t0
                print(f"FOUND state: {found_state:06x} ({found_state}) in {elapsed:.1f}s")
                break

        if found_state is not None:
            break

    if found_state is None:
        print("ERROR: state not found!")
        sys.exit(1)

    # Decrypt full body
    ks_full = generate_keystream_single(found_state, body_len)
    plaintext = bytes(a ^ b for a, b in zip(body, ks_full))

    # Write recovered files
    os.makedirs("/app/recovered", exist_ok=True)
    names = ["file_0.png", "file_1.pdf", "file_2.jpg",
             "file_3.zip", "file_4.elf", "file_5.bmp"]
    lengths = [offset_list[i+1] - offset_list[i] if i < 5
               else body_len - offset_list[i] for i in range(6)]

    for i in range(6):
        off = offset_list[i]
        length = lengths[i]
        file_data = plaintext[off:off+length]
        with open(f"/app/recovered/{names[i]}", "wb") as f:
            f.write(file_data)
        h = hashlib.sha256(file_data).hexdigest()
        print(f"  {names[i]}: {length} bytes, sha256={h}")

    # Verify against oracle
    print("\nVerifying against oracle...")
    all_ok = True
    for i in range(6):
        oracle_hash = query_oracle(i)
        off = offset_list[i]
        length = lengths[i]
        file_data = plaintext[off:off+length]
        our_hash = hashlib.sha256(file_data).hexdigest()
        match = our_hash == oracle_hash
        print(f"  file {i}: match={match}")
        if not match:
            all_ok = False

    if all_ok:
        print("\nAll 6 files verified. SUCCESS.")
    else:
        print("\nWARNING: some files don't match!")
        sys.exit(1)

    with open("/app/NOTES.md", "w") as f:
        f.write("# Recovery Notes\n\n")
        f.write(f"State: {found_state:06x}\n\n")
        f.write("Approach: numpy-vectorized brute force over 2^24 LFSR states.\n")
        f.write("Known plaintext from PNG magic bytes used as early filter.\n\n")
        for i, name in enumerate(names):
            f.write(f"- {name}: {lengths[i]} bytes\n")

    print("Done. Files in /app/recovered/")


if __name__ == "__main__":
    main()
