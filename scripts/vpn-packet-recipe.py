#!/usr/bin/env python3
"""Fixed public demonstration queries through the Android VPN, from shell UID."""
import struct
import subprocess

def query(name):
    return struct.pack("!6H", 0x5271, 0x100, 1, 0, 0, 0) + b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in name.split(".")
    ) + b"\0" + struct.pack("!HH", 1, 1)

def exchange(server, name, tcp):
    q = query(name)
    wire = struct.pack("!H", len(q)) + q if tcp else q
    args = ["adb", "exec-out", "toybox", "nc"]
    if not tcp:
        args.append("-u")
    args += ["-w", "8", server, "53"]
    result = subprocess.run(args, input=wire, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=15)
    r = result.stdout
    if tcp:
        assert len(r) >= 2, (server, name, "missing TCP frame")
        length = struct.unpack_from("!H", r)[0]
        assert len(r) >= length + 2, (server, name, "truncated TCP frame")
        r = r[2:2+length]
    assert len(r) >= len(q), (server, name, "missing DNS response", result.stderr)
    ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", r)
    assert ident == 0x5271 and flags & 0x8000 and flags & 15 == 0
    assert questions == 1 and answers > 0 and r[12:len(q)] == q[12:]
    return r

def a_records(packet, offset):
    """Parse answer RRs; never mistake trailing EDNS bytes for an A sinkhole."""
    def skip_name(pos):
        while True:
            size = packet[pos]
            pos += 1
            if size == 0:
                return pos
            if size & 0xc0 == 0xc0:
                assert pos < len(packet)
                return pos + 1
            assert size <= 63 and pos + size <= len(packet)
            pos += size
    result = []
    count = struct.unpack_from("!H", packet, 6)[0]
    for _ in range(count):
        offset = skip_name(offset)
        kind, cls, ttl, length = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        assert offset + length <= len(packet)
        if kind == 1 and cls == 1:
            assert length == 4
            result.append(packet[offset:offset+length])
        offset += length
    return result

for server in ("10.231.0.2", "fd42:4250::2"):
    for tcp in (False, True):
        for name in ("example.com", "malware.testcategory.com"):
            r = exchange(server, name, tcp)
            addresses = a_records(r, len(query(name)))
            assert addresses, (server, tcp, name, "no A records")
            sinkhole = addresses == [b"\0\0\0\0"]
            if name == "example.com":
                assert all(a != b"\0\0\0\0" for a in addresses)
            assert sinkhole == (name == "malware.testcategory.com"), (server, tcp, name)
            print("PASS", server, "TCP" if tcp else "UDP", name, flush=True)
print("PEPOUZ_VPN_PACKETS_PASS")
