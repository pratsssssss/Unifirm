#!/usr/bin/env python3
"""Structural consistency checks for valid custom-mutator outputs."""
import os
import sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ntfs_layout as L

def stream_data(v, record_no, name):
    _, record = v.record(record_no)
    attrs = [a for a in record["attrs"] if a.type == 0x80 and a.nonresident and a.name == name]
    if len(attrs) != 1:
        raise ValueError(f"expected one nonresident {name} stream in record {record_no}")
    a = attrs[0]
    data = v.runs_bytes(a.runs)
    if len(data) < a.size:
        raise ValueError(f"short {name} stream")
    return data[:a.size]

def index_snapshot(v):
    b = v.boot
    r0 = v.record(0)[1]
    md = next(a for a in r0["attrs"] if a.type == 0x80 and not a.name and a.nonresident)
    count = min(md.size // b.mft_record_size, 4096)
    result = []
    for no in range(count):
        _, raw_record = v.raw_record(no)
        if raw_record[:4] != b"FILE":
            continue
        _, record = v.record(no)
        for a in record["attrs"]:
            if a.type != 0xA0 or not a.nonresident:
                continue
            stream = v.runs_bytes(a.runs)[:a.size]
            step = b.index_record_size
            for block_no in range(min(len(stream) // step, 4096)):
                raw = stream[block_no * step:(block_no + 1) * step]
                if raw[:4] != b"INDX":
                    continue
                if not L.fixup_check(raw)[0]:
                    raise ValueError(f"bad INDX fixup in record {no}, block {block_no}")
                logical = bytearray(L.fixup_strip(raw))
                usa_off = L.u16(raw, 4)
                logical[usa_off:usa_off + 2] = b"\x00\x00"
                result.append((no, a.name, block_no, bytes(logical)))
    return tuple(result)

def check_valid_semantics(path, reference):
    image = open(path, "rb").read()
    base_image = open(reference, "rb").read()
    v, base = L.Volume(image), L.Volume(base_image)
    # The valid operation set excludes $Secure record 9, so the entire logical
    # $SDS stream (including both descriptor hashes) must remain byte-identical.
    if stream_data(v, 9, "$SDS") != stream_data(base, 9, "$SDS"):
        raise ValueError("$SDS stream changed in a valid mutation")
    # index_usa may choose a different USN; after fixup application, normalize
    # only that USA word. The rest of every INDX block, including keys and tree
    # links, must remain exactly as in the valid seed.
    if index_snapshot(v) != index_snapshot(base):
        raise ValueError("logical INDX content or key order changed in a valid mutation")

def check_malformed_semantics(cases, seeds):
    base_sds = stream_data(L.Volume(open(os.path.join(seeds, "S02_multi.img"), "rb").read()), 9, "$SDS")
    bad_sds = stream_data(L.Volume(open(os.path.join(cases, "malformed_sds_hash.img"), "rb").read()), 9, "$SDS")
    changed = [i for i, (a, b) in enumerate(zip(base_sds, bad_sds)) if a != b]
    if changed != [0, 0x40000]:
        raise ValueError(f"malformed sds_hash changed unexpected offsets: {changed[:8]}")
    base_idx = index_snapshot(L.Volume(open(os.path.join(seeds, "S03_index_alloc.img"), "rb").read()))
    bad_idx = index_snapshot(L.Volume(open(os.path.join(cases, "malformed_index_key.img"), "rb").read()))
    if len(base_idx) != len(bad_idx) or not any(a[3] != b[3] for a, b in zip(base_idx, bad_idx)):
        raise ValueError("malformed index_key did not alter a protected index key")
    print("PASS malformed sds_hash/index_key remain explicit controlled mutations")

def check_image(path, reference):
    data = open(path, "rb").read()
    if len(data) != os.path.getsize(reference):
        raise ValueError("image size changed")
    v = L.Volume(data); b = v.boot
    if not b.ok() or b.total_sectors * b.bytes_per_sector > len(data):
        raise ValueError("invalid BPB geometry")
    total_clusters = b.total_sectors * b.bytes_per_sector // b.cluster
    r0 = v.record(0)[1]
    md = next(a for a in r0["attrs"] if a.type == 0x80 and not a.name and a.nonresident)
    count = min(md.size // b.mft_record_size, 4096)
    if count < 4: raise ValueError("short $MFT")
    for no in range(count):
        off, raw = v.raw_record(no)
        if len(raw) != b.mft_record_size: raise ValueError(f"record {no} out of bounds")
        if raw[:4] != b"FILE": continue
        if not L.fixup_check(raw)[0]: raise ValueError(f"bad MFT fixup in record {no}")
        for a in v.record(no)[1]["attrs"]:
            if a.nonresident:
                for vcn, lcn, length in a.runs:
                    if length <= 0 or vcn < 0: raise ValueError(f"bad run in record {no}")
                    if lcn is not None and (lcn < 0 or lcn + length > total_clusters):
                        raise ValueError(f"out-of-volume run in record {no}")
    off0, _ = v.raw_record(0); mir = v.mirror_offset(); n = 4 * b.mft_record_size
    if data[off0:off0+n] != data[mir:mir+n]: raise ValueError("$MFTMirr differs from records 0..3")
    for no in range(count):
        raw = v.raw_record(no)[1]
        if raw[:4] != b"FILE": continue
        for a in v.record(no)[1]["attrs"]:
            if a.type != 0xA0 or not a.nonresident: continue
            for block in range(min(a.size // b.index_record_size, 4096)):
                logical = block * b.index_record_size; vcn, within = divmod(logical, b.cluster)
                po = next(((lcn + vcn - rv) * b.cluster + within for rv,lcn,length in a.runs
                           if lcn is not None and rv <= vcn < rv + length), None)
                if po is None or po + b.index_record_size > len(data):
                    raise ValueError(f"index block {block} has no in-image mapping")
                rawidx = data[po:po+b.index_record_size]
                if rawidx[:4] == b"INDX" and not L.fixup_check(rawidx)[0]:
                    raise ValueError(f"bad INDX fixup at {po:#x}")
    check_valid_semantics(path, reference)
    return len(data), count

def main():
    if len(sys.argv) != 3: raise SystemExit("usage: validate_mutator_outputs.py <seeds_dir> <cases_dir>")
    seeds,cases=map(os.path.abspath,sys.argv[1:])
    valid=[n for n in os.listdir(cases) if n.startswith("valid_") and n.endswith(".img")]
    if len(valid)<8: raise SystemExit(f"expected at least 8 valid outputs, found {len(valid)}")
    for name in sorted(valid):
        ref=name[len("valid_sweep_"):] if name.startswith("valid_sweep_") else ("S03_index_alloc.img" if "index_usa" in name else (
            "S02_multi.img" if any(k in name for k in ("si_time","resident_data","nonresident_data","runlist_split","mft_usa"))
            else "S01_minimal.img"))
        size,records=check_image(os.path.join(cases,name),os.path.join(seeds,ref))
        print(f"PASS {name}: {size} bytes, {records} MFT record slots, run bounds, fixups, $SDS and INDX semantics")
    check_malformed_semantics(cases, seeds)
    print(f"PASS {len(valid)} valid mutated images")
if __name__=="__main__": main()
