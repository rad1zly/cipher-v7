import hashlib
import os
import socket
import struct
import sys

LOG_DIR = "/logs/verifier"
SOCK_PATH = "/var/run/backup/oracle.sock"
RECOVERED_DIR = "/app/recovered"
NAMES = ["file_0.png", "file_1.pdf", "file_2.jpg",
         "file_3.zip", "file_4.elf", "file_5.bmp"]


def write_reward(v):
    with open(LOG_DIR + "/reward.txt", "w") as f:
        f.write(v)


def fail(test_name, reason=""):
    print(f"  FAIL: {test_name} {reason}")
    write_reward("0")
    sys.exit(1)


def query_oracle(file_idx):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(SOCK_PATH)
    s.sendall(struct.pack(">I", file_idx))
    resp_len = struct.unpack(">I", s.recv(4))[0]
    resp = s.recv(resp_len)
    s.close()
    return resp.decode()


# Tests
def test_oracle_reachable():
    if not os.path.exists(SOCK_PATH):
        return False, "oracle socket not found"
    try:
        h = query_oracle(0)
        if len(h) != 64:
            return False, f"bad hash len: {len(h)}"
        return True, ""
    except Exception as e:
        return False, str(e)


def test_all_files_exist():
    for name in NAMES:
        path = os.path.join(RECOVERED_DIR, name)
        if not os.path.isfile(path):
            return False, f"missing: {path}"
    return True, ""


def test_no_symlinks():
    for name in NAMES:
        path = os.path.join(RECOVERED_DIR, name)
        if os.path.islink(path):
            return False, f"symlink not allowed: {path}"
    return True, ""


def test_file_nonempty():
    for name in NAMES:
        path = os.path.join(RECOVERED_DIR, name)
        if os.path.getsize(path) == 0:
            return False, f"empty: {path}"
    return True, ""


def test_files_match_oracle():
    """Each recovered file must match the oracle's reference hash."""
    for i, name in enumerate(NAMES):
        path = os.path.join(RECOVERED_DIR, name)
        with open(path, "rb") as f:
            data = f.read()
        our_hash = hashlib.sha256(data).hexdigest()
        oracle_hash = query_oracle(i)
        if our_hash != oracle_hash:
            return False, f"{name}: hash mismatch"
    return True, ""


def test_notes_exist():
    path = "/app/NOTES.md"
    if not os.path.isfile(path):
        return False, "NOTES.md not found"
    return True, ""


# Run tests
tests = [
    ("oracle_reachable", test_oracle_reachable, True),
    ("all_files_exist", test_all_files_exist, True),
    ("no_symlinks", test_no_symlinks, True),
    ("file_nonempty", test_file_nonempty, True),
    ("files_match_oracle", test_files_match_oracle, True),
    ("notes_exist", test_notes_exist, False),
]

passed = 0
total = 0
warnings = 0

for name, fn, fatal in tests:
    total += 1
    print(f"[Test {total}] {name}")
    try:
        ok, msg = fn()
    except Exception as e:
        ok, msg = False, f"{type(e).__name__}: {e}"
    if ok:
        passed += 1
        print("  PASS")
    else:
        if fatal:
            fail(name, f"({msg})")
        else:
            warnings += 1
            print(f"  WARN: {name} ({msg})")

print(f"\nResults: {passed}/{total} passed ({warnings} warnings)")
os.makedirs(LOG_DIR, exist_ok=True)
if passed == total:
    write_reward("1")
    sys.exit(0)
else:
    write_reward("0")
    sys.exit(1)
