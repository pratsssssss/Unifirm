#!/usr/bin/env python3
"""ntfs_layout.py -- minimal, read-only NTFS structure parser (U1).

Used by the structure experiments and, later, by the mutator design. It only
reads the structures U1 needs and never writes an image; helpers that build a
modified copy return new bytes.

Covered:
  * boot sector (BPB): sector/cluster size, total sectors, $MFT / $MFTMirr
    LCN, MFT-record and index-record size, serial, 0x55AA signature;
  * multi-sector "fixups" (update sequence array) for FILE and INDX records,
    always in 512-byte strides (NTFS_BLOCK_SIZE), whatever the sector size:
    verify, strip (apply) and re-protect (rebuild after an edit);
  * MFT records: header fields and the attribute list (type, name,
    resident/non-resident, sizes, runlist);
  * runlist decoding; mapping of MFT record numbers through $MFT's $DATA runs.

Standard NTFS on-disk layout (little-endian). Not a validator: it reports what
it finds and raises ValueError on things it cannot parse.
"""
import struct

ATTR_NAMES = {
    0x10: "$STANDARD_INFORMATION", 0x20: "$ATTRIBUTE_LIST", 0x30: "$FILE_NAME",
    0x40: "$OBJECT_ID", 0x50: "$SECURITY_DESCRIPTOR", 0x60: "$VOLUME_NAME",
    0x70: "$VOLUME_INFORMATION", 0x80: "$DATA", 0x90: "$INDEX_ROOT",
    0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP", 0xC0: "$REPARSE_POINT",
    0xD0: "$EA_INFORMATION", 0xE0: "$EA", 0x100: "$LOGGED_UTILITY_STREAM",
}
SYSTEM_FILES = ["$MFT", "$MFTMirr", "$LogFile", "$Volume", "$AttrDef", ".",
                "$Bitmap", "$Boot", "$BadClus", "$Secure", "$UpCase", "$Extend"]


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]
def s8(b, o): return struct.unpack_from("<b", b, o)[0]


def _size_field(v, cluster):
    """BPB clusters-per-record field: >0 clusters, <0 means 2**-v bytes."""
    return v * cluster if v > 0 else 1 << (-v)


class Boot:
    def __init__(self, img, off=0):
        b = img[off:off + 512]
        if len(b) < 512:
            raise ValueError("short boot sector")
        self.oem = b[3:11]
        self.bytes_per_sector = u16(b, 0x0B)
        self.sectors_per_cluster = b[0x0D]
        self.total_sectors = u64(b, 0x28)
        self.mft_lcn = u64(b, 0x30)
        self.mftmirr_lcn = u64(b, 0x38)
        self.cluster = self.bytes_per_sector * self.sectors_per_cluster
        self.mft_record_size = _size_field(s8(b, 0x40), self.cluster)
        self.index_record_size = _size_field(s8(b, 0x44), self.cluster)
        self.serial = u64(b, 0x48)
        self.signature = u16(b, 0x1FE)

    def ok(self):
        return (self.oem == b"NTFS    " and self.signature == 0xAA55 and
                self.bytes_per_sector in (512, 1024, 2048, 4096) and self.cluster > 0)

    def __repr__(self):
        return (f"Boot(oem={self.oem!r} bps={self.bytes_per_sector} spc={self.sectors_per_cluster} "
                f"cluster={self.cluster} total_sectors={self.total_sectors} mft_lcn={self.mft_lcn} "
                f"mftmirr_lcn={self.mftmirr_lcn} mft_rec={self.mft_record_size} "
                f"idx_rec={self.index_record_size} serial={self.serial:#x} sig={self.signature:#06x})")


# ------------------------------- fixups -------------------------------------
def fixup_info(rec):
    usa_off, usa_cnt = u16(rec, 4), u16(rec, 6)
    return usa_off, usa_cnt


def fixup_check(rec, sector=512):
    """Return (ok, details) for a protected (on-disk) FILE/INDX record."""
    usa_off, usa_cnt = fixup_info(rec)
    if usa_cnt < 2 or usa_off + 2 * usa_cnt > len(rec) or (usa_cnt - 1) * sector > len(rec):
        return False, f"bad USA geometry off={usa_off} cnt={usa_cnt}"
    usn = rec[usa_off:usa_off + 2]
    bad = [i for i in range(1, usa_cnt) if rec[i * sector - 2:i * sector] != usn]
    return (not bad), (f"usn={usn.hex()} bad_sectors={bad}" if bad else f"usn={usn.hex()} ok")


def fixup_strip(rec, sector=512):
    """On-disk -> in-memory: put the saved words back. Raises if inconsistent."""
    ok, why = fixup_check(rec, sector)
    if not ok:
        raise ValueError("fixup mismatch: " + why)
    r = bytearray(rec)
    usa_off, usa_cnt = fixup_info(rec)
    for i in range(1, usa_cnt):
        r[i * sector - 2:i * sector] = rec[usa_off + 2 * i:usa_off + 2 * i + 2]
    return bytes(r)


def fixup_protect(mem, sector=512, new_usn=None):
    """In-memory -> on-disk: save the last word of each sector into the USA and
    write the USN there. Increments the USN unless new_usn is given."""
    r = bytearray(mem)
    usa_off, usa_cnt = fixup_info(mem)
    usn = u16(mem, usa_off)
    usn = ((usn + 1) & 0xFFFF or 1) if new_usn is None else new_usn
    struct.pack_into("<H", r, usa_off, usn)
    for i in range(1, usa_cnt):
        r[usa_off + 2 * i:usa_off + 2 * i + 2] = mem[i * sector - 2:i * sector]
        struct.pack_into("<H", r, i * sector - 2, usn)
    return bytes(r)


# ------------------------------- runlists -----------------------------------
def decode_runs(b, off, end):
    """Return [(vcn, lcn_or_None, length)]; lcn None = sparse."""
    runs, vcn, lcn = [], 0, 0
    while off < end and b[off]:
        h = b[off]; ln, lo = h & 0xF, h >> 4; off += 1
        if ln == 0 or off + ln + lo > end:
            raise ValueError("bad run header")
        length = int.from_bytes(b[off:off + ln], "little"); off += ln
        if lo:
            delta = int.from_bytes(b[off:off + lo], "little", signed=True); off += lo
            lcn += delta
            runs.append((vcn, lcn, length))
        else:
            runs.append((vcn, None, length))
        vcn += length
    return runs


# ------------------------------- records ------------------------------------
class Attr:
    pass


def parse_record(mem):
    """Parse an in-memory (fixups stripped) FILE record."""
    if mem[:4] != b"FILE":
        raise ValueError(f"not a FILE record: {mem[:4]!r}")
    rec = {"lsn": u64(mem, 8), "seq": u16(mem, 0x10), "links": u16(mem, 0x12),
           "attr_off": u16(mem, 0x14), "flags": u16(mem, 0x16),
           "bytes_in_use": u32(mem, 0x18), "bytes_alloc": u32(mem, 0x1C),
           "base": u64(mem, 0x20), "next_attr_id": u16(mem, 0x28), "attrs": []}
    off = rec["attr_off"]
    while off + 8 <= len(mem):
        t = u32(mem, off)
        if t == 0xFFFFFFFF:
            break
        ln = u32(mem, off + 4)
        if ln < 0x18 or off + ln > len(mem):
            raise ValueError(f"bad attribute length {ln} at {off:#x}")
        a = Attr()
        a.off, a.type, a.length = off, t, ln
        a.nonresident, a.name_len, a.name_off = mem[off + 8], mem[off + 9], u16(mem, off + 10)
        a.flags, a.id = u16(mem, off + 12), u16(mem, off + 14)
        a.name = mem[off + a.name_off:off + a.name_off + 2 * a.name_len].decode("utf-16-le", "replace")
        if a.nonresident:
            a.start_vcn, a.last_vcn = u64(mem, off + 0x10), u64(mem, off + 0x18)
            a.runs_off, a.alloc, a.size, a.init = u16(mem, off + 0x20), u64(mem, off + 0x28), u64(mem, off + 0x30), u64(mem, off + 0x38)
            a.runs = decode_runs(mem, off + a.runs_off, off + ln)
        else:
            a.value_len, a.value_off = u32(mem, off + 0x10), u16(mem, off + 0x14)
            a.value = mem[off + a.value_off:off + a.value_off + a.value_len]
        rec["attrs"].append(a)
        off += ln
    return rec


class Volume:
    """Read-only view: boot sector + MFT record access by number."""

    def __init__(self, img):
        self.img = img
        self.boot = Boot(img)
        if not self.boot.ok():
            raise ValueError(f"not an NTFS boot sector: {self.boot}")
        b = self.boot
        self.mft_off = b.mft_lcn * b.cluster
        # bootstrap: record 0 is at the start of $MFT; its $DATA runs map the rest
        r0 = parse_record(fixup_strip(img[self.mft_off:self.mft_off + b.mft_record_size]))
        data = [a for a in r0["attrs"] if a.type == 0x80 and not a.name]
        self.mft_runs = data[0].runs if data and data[0].nonresident else [(0, b.mft_lcn, 1 << 30)]

    def record_offset(self, n):
        b = self.boot
        byte = n * b.mft_record_size
        vcn, within = divmod(byte, b.cluster)
        for rv, lcn, ln in self.mft_runs:
            if rv <= vcn < rv + ln and lcn is not None:
                return (lcn + vcn - rv) * b.cluster + within
        raise ValueError(f"MFT record {n} not mapped")

    def raw_record(self, n):
        o = self.record_offset(n)
        return o, self.img[o:o + self.boot.mft_record_size]

    def record(self, n):
        o, raw = self.raw_record(n)
        return o, parse_record(fixup_strip(raw))

    def mirror_offset(self):
        return self.boot.mftmirr_lcn * self.boot.cluster

    def backup_boot_offset(self):
        """mkntfs/Windows put the backup boot sector in the last sector."""
        return (self.boot.total_sectors) * self.boot.bytes_per_sector

    def runs_bytes(self, runs):
        """Concatenate the clusters of a runlist (sparse runs -> zeros)."""
        c = self.boot.cluster
        out = bytearray()
        for _, lcn, ln in runs:
            out += (bytes(ln * c) if lcn is None else self.img[lcn * c:(lcn + ln) * c])
        return bytes(out)


def describe(img):
    """Human-readable summary used in reports."""
    v = Volume(img)
    lines = [repr(v.boot), f"$MFT runs: {v.mft_runs}",
             f"$MFTMirr at {v.mirror_offset():#x}, backup boot at {v.backup_boot_offset():#x}"]
    for n in range(0, 16):
        try:
            o, r = v.record(n)
        except ValueError as e:
            lines.append(f"  rec {n:2d}: {e}")
            continue
        names = [a.value[0x42:0x42 + 2 * a.value[0x40]].decode("utf-16-le", "replace")
                 for a in r["attrs"] if a.type == 0x30 and not a.nonresident]
        attrs = " ".join(f"{ATTR_NAMES.get(a.type, hex(a.type))}{'('+a.name+')' if a.name else ''}"
                         f"{'[NR]' if a.nonresident else ''}" for a in r["attrs"])
        lines.append(f"  rec {n:2d} @{o:#x} flags={r['flags']:#x} names={names} {attrs}")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    print(describe(open(sys.argv[1], "rb").read()))
