"""Compile the shared production engine against independent Python HMAC vectors."""
import hmac
import os
from pathlib import Path
import subprocess
import tempfile


def array(data):
    return "{" + ",".join(map(str, data)) + "}"


def vectors():
    for device in (b"car-main", b"gate-main"):
        for op, result, slot in ((49, 6, 0), (50, 2, 7), (50, 3, 7), (50, 5, 7),
                                 (51, 2, 7), (51, 0, 0), (53, 6, 16),
                                 (53, 6, 0), (50, 2, 0), (51, 2, 0)):
            request_id = bytes([slot, *range(17, 32)]) if op == 50 else bytes(range(16))
            if op == 53:
                request_id = bytes([slot, *range(1, 8)]) + bytes(8)
            if op == 51 and result == 2:
                request_id = bytes([slot, *range(17, 32)])
            compact_owner = slot == 0 and (op == 53 or result == 2)
            binding = device + (b"-press" if compact_owner else b"")
            prefix = bytes([op]) + request_id
            body = b"\0" + binding + b"\0" + bytes([op]) + request_id + bytes(range(16, 32))
            request = b"BLEKEY-V3" + body
            reply = b"BLEKEY-V3-ACK" + body + bytes([result])
            def mac(data):
                return hmac.digest(b"synthetic-review-key", data, "sha256")
            yield ('{"%s",%d,%s,%s,%s,%s,%d,%d,%s,%s},\n' % (
                binding.decode(), result, array(request), array(reply), array(mac(request)), array(mac(reply)),
                len(request), len(reply), array(prefix + mac(request)[:16]),
                array(bytes([211, op, result]) + mac(reply)[:16])))


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    (root / "key_vectors.inc").write_text("".join(vectors()))
    binary = root / ("test.exe" if os.name == "nt" else "test")
    subprocess.run([os.getenv("CC", "cc"), "-Wall", "-Werror", "-I.", "-I" + folder,
                    "ESP32-C3_Firmware/tests/key_v3_test.c", "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
