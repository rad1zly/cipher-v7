#!/usr/bin/env python3
"""
Build-time generator for the encrypted backup.

Produces a 512-byte plaintext header + an XOR-encrypted body containing
six small file blobs (PNG, PDF, JPEG, ZIP, ELF, BMP). The cipher is a
24-bit LFSR driven through a non-linear filter function.

The state is saved to a base64-encoded file so the oracle service can
reproduce the reference decryption at runtime.
"""
import base64
import hashlib
import os
import struct
import sys
import time
import zlib

# LFSR-24 with primitive polynomial x^24 + x^4 + x^3 + x + 1
LFSR_N = 24
LFSR_MASK = (1 << LFSR_N) - 1
LFSR_POLY = (0, 1, 3, 4)


def lfsr_step(state):
    """Clock LFSR once. Returns (output_bit, new_state)."""
    out = state & 1
    fb = 0
    for p in LFSR_POLY:
        fb ^= (state >> p) & 1
    state = ((state >> 1) | (fb << (LFSR_N - 1))) & LFSR_MASK
    return out, state


def filter_fn(six_bits):
    """Non-linear filter: f(b0..b5) = (b0 & b3) ^ (b1 & b2) ^ b5"""
    b0 = (six_bits >> 0) & 1
    b1 = (six_bits >> 1) & 1
    b2 = (six_bits >> 2) & 1
    b3 = (six_bits >> 3) & 1
    b5 = (six_bits >> 5) & 1
    return (b0 & b3) ^ (b1 & b2) ^ b5


def generate_keystream(initial_state, n_bytes):
    """Generate n_bytes of keystream. Each byte = 8 filter output bits.
    Each filter call = 6 LFSR steps. So 48 LFSR steps per byte."""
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


# --- File payloads ---

def make_png():
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF
    ihdr = struct.pack(">I", 13) + b"IHDR" + ihdr_data + struct.pack(">I", ihdr_crc)
    raw = b"\x00" + (b"\xff\x00\x00" * 16)
    idat_data = zlib.compress(raw)
    idat_crc = zlib.crc32(b"IDAT" + idat_data) & 0xFFFFFFFF
    idat = struct.pack(">I", len(idat_data)) + b"IDAT" + idat_data + struct.pack(">I", idat_crc)
    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return sig + ihdr + idat + iend


def make_pdf():
    return b"""%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj
xref
0 4
0000000000 65535 f
0000000009 00000 n
0000000058 00000 n
0000000115 00000 n
trailer
<< /Size 4 /Root 1 0 R >>
startxref
180
%%EOF
"""


def make_jpeg():
    soi = b"\xff\xd8"
    app0_data = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    app0 = b"\xff\xe0" + struct.pack(">H", len(app0_data) + 2) + app0_data
    dqt_data = bytes([16] * 64)
    dqt = b"\xff\xdb" + struct.pack(">H", len(dqt_data) + 2) + b"\x00" + dqt_data
    sof0_data = b"\x08\x00\x02\x00\x02\x01\x01\x11\x00"
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof0_data) + 2) + sof0_data
    dht_data = b"\x00" + bytes([0] * 16)
    dht = b"\xff\xc4" + struct.pack(">H", len(dht_data) + 2) + dht_data
    sos_data = b"\x01\x01\x00\x00\x3f\x00"
    sos = b"\xff\xda" + struct.pack(">H", len(sos_data) + 2) + sos_data + b"\x00"
    eoi = b"\xff\xd9"
    return soi + app0 + dqt + sof0 + dht + sos + eoi


def make_zip():
    return b"PK\x05\x06" + b"\x00" * 18


def make_elf():
    e_ident = b"\x7fELF" + b"\x02" + b"\x01" + b"\x01" + b"\x00" * 9
    hdr = e_ident + struct.pack("<HHIQQQIHHHHHH",
        2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 1, 0, 0x400000, 0, 32, 32)
    return hdr + phdr + b"\xcc" * 32


def make_bmp():
    fh = b"BM" + struct.pack("<I", 54 + 8) + b"\x00" * 4 + struct.pack("<I", 54)
    dib = struct.pack("<IiiHHIIiiII", 40, 2, 2, 1, 24, 0, 8, 0, 0, 2, 0)
    px = b"\xff\x00\x00\x00\xff\x00" + b"\x00\x00\xff\xff\xff\xff"
    return fh + dib + px


def main():
    if len(sys.argv) < 3:
        print("usage: generate_backup.py <output_bin> <output_state>")
        sys.exit(1)

    blobs = [make_png(), make_pdf(), make_jpeg(), make_zip(), make_elf(), make_bmp()]
    body = b"".join(blobs)
    body_len = len(body)

    # Header (exactly 512 bytes)
    offsets = []
    cursor = 0
    for blob in blobs:
        offsets.append(cursor)
        cursor += len(blob)
    hexes = ",".join(f"0x{o:x}" for o in offsets)
    header_text = (
        f"BACKUP_V1\nFileCount=6\nOffsetList={hexes}\n"
        f"CreatedAt=2014-11-22T03:14:07Z\n"
        f"Cipher=LegacyLFSR24-Filter-v0.1\n"
    ).encode()
    assert len(header_text) < 512, f"header too long: {len(header_text)}"
    header = header_text + b"#" * (512 - len(header_text))
    assert len(header) == 512, f"header len {len(header)} != 512"

    # State from /dev/urandom (24 bits)
    initial_state = int.from_bytes(os.urandom(3), "big")
    if initial_state == 0:
        initial_state = 1

    # Encrypt body
    ks = generate_keystream(initial_state, body_len)
    encrypted_body = bytes(a ^ b for a, b in zip(body, ks))

    # Write encrypted backup
    with open(sys.argv[1], "wb") as f:
        f.write(header)
        f.write(encrypted_body)

    # Write state
    state_bytes = initial_state.to_bytes(3, "big")
    with open(sys.argv[2], "wb") as f:
        f.write(base64.b64encode(state_bytes))

    # Verify round-trip
    ks2 = generate_keystream(initial_state, body_len)
    ref = bytes(a ^ b for a, b in zip(encrypted_body, ks2))
    assert ref == body, "round-trip failed"

    # Print info
    print(f"state: {initial_state:06x}")
    print(f"body_len: {body_len}, total_file: {512 + body_len}")
    for i, (blob, off) in enumerate(zip(blobs, offsets)):
        h = hashlib.sha256(blob).hexdigest()
        names = ['PNG', 'PDF', 'JPEG', 'ZIP', 'ELF', 'BMP']
        print(f"  {i}\t{off}\t{len(blob)}\t{names[i]}\t{h}")


if __name__ == "__main__":
    main()
