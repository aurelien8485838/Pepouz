#!/usr/bin/env python3
"""Give a disposable copy of an APK another version, for an update rehearsal. Same length name only."""
import struct
import sys
import zipfile

source, target, old, new, code = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
if len(old) != len(new):
    raise SystemExit("same length required")


def patch(data):
    data = bytearray(data)
    hits = 0
    for encoding in ("utf-16-le", "utf-8"):
        a = data.find(old.encode(encoding))
        while a >= 0:
            data[a:a + len(old.encode(encoding))] = new.encode(encoding)
            hits += 1
            a = data.find(old.encode(encoding))
    if hits != 1:
        raise SystemExit("version name found %d times" % hits)
    # The resource map gives the index of android:versionCode (0x0101021b); its value follows in the manifest tag.
    offset, ids, done = 8, [], 0
    while offset < len(data):
        kind, header, size = struct.unpack_from("<HHI", data, offset)
        if kind == 0x0180:
            ids = list(struct.unpack_from("<%dI" % ((size - header) // 4), data, offset + header))
        if kind == 0x0102:
            start, length, count = struct.unpack_from("<HHH", data, offset + header + 8)
            for i in range(count):
                at = offset + header + start + i * length
                name = struct.unpack_from("<I", data, at + 4)[0]
                if name < len(ids) and ids[name] == 0x0101021B:
                    struct.pack_into("<I", data, at + 16, code)
                    done += 1
        offset += size
    if done != 1:
        raise SystemExit("version code not found")
    return bytes(data)


with zipfile.ZipFile(source) as a, zipfile.ZipFile(target, "w") as b:
    for item in a.infolist():
        body = a.read(item)
        b.writestr(item, patch(body) if item.filename == "AndroidManifest.xml" else body, item.compress_type)
