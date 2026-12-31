#!/usr/bin/env python3
"""ntfs_experiments.py -- controlled NTFS corruptions to learn what chkufsd validates.

    python3 ntfs_experiments.py <seeds_dir> <out_dir>

Builds one variant per experiment from a seed image (seeds are only read) and
writes <out_dir>/<id>.img plus <out_dir>/experiments.json describing exactly
what was changed. "reprotect" says whether the edited MFT/INDX record had its
fixups rebuilt after the edit (i.e. the edit is fixup-consistent) or not.
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ntfs_layout as L  # noqa: E402


def find_record(v, name):
    """MFT record number whose $FILE_NAME equals name (first match)."""
    n = 0
    while n < 4096:
        try:
            o, raw = v.raw_record(n)
        except ValueError:
            break
        if raw[:4] == b"FILE":
            try:
                r = L.parse_record(L.fixup_strip(raw))
            except ValueError:
                n += 1
                continue
            for a in r["attrs"]:
                if a.type == 0x30 and not a.nonresident:
                    nm = a.value[0x42:0x42 + 2 * a.value[0x40]].decode("utf-16-le", "replace")
                    if nm == name:
                        return n, o, r
        n += 1
    raise KeyError(name)


def edit_record(img, v, recno, fn, reprotect=True):
    """Apply fn(mem: bytearray, rec: dict) to an in-memory copy of record recno."""
    o, raw = v.raw_record(recno)
    mem = bytearray(L.fixup_strip(raw))
    rec = L.parse_record(bytes(mem))
    fn(mem, rec)
    if reprotect:
        usn = L.u16(raw, L.u16(raw, 4))
        new = L.fixup_protect(bytes(mem), new_usn=usn)
    else:
        # write the edited bytes but keep the ON-DISK sector-end words (= USN)
        new = bytearray(mem)
        usa_off, usa_cnt = L.fixup_info(raw)
        for i in range(1, usa_cnt):
            new[i * 512 - 2:i * 512] = raw[i * 512 - 2:i * 512]
        new[usa_off:usa_off + 2 * usa_cnt] = raw[usa_off:usa_off + 2 * usa_cnt]
        new = bytes(new)
    img[o:o + len(raw)] = new
    return o


def attr(rec, t, name=""):
    for a in rec["attrs"]:
        if a.type == t and a.name == name:
            return a
    raise KeyError(hex(t))


def data_runs(v, rec, t=0x80, name=""):
    return attr(rec, t, name).runs


def main():
    seeds, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    exps = []

    def load(seed):
        b = bytearray(open(os.path.join(seeds, seed + ".img"), "rb").read())
        return b, L.Volume(bytes(b))

    def save(eid, seed, img, what, structure, reprotect=None, offsets=()):
        open(os.path.join(out, eid + ".img"), "wb").write(img)
        exps.append({"id": eid, "seed": seed, "structure": structure, "change": what,
                     "reprotect": reprotect, "offsets": [hex(x) for x in offsets]})

    # ---- references: unmodified seeds -------------------------------------
    for s in ("S01_minimal", "S02_multi", "S03_index_alloc"):
        img, _ = load(s)
        save("R_" + s, s, img, "unmodified seed (reference)", "none")

    # ---- boot sector ---------------------------------------------------------
    img, v = load("S02_multi"); img[0:512] = bytes(512)
    save("B01_primary_boot_zeroed", "S02_multi", img, "sector 0 zeroed; backup intact", "boot", offsets=[0])
    img, v = load("S02_multi"); struct.pack_into("<H", img, 0x0B, 0x0300)
    save("B02_primary_bps_invalid", "S02_multi", img, "primary BPB bytes/sector = 0x300", "boot", offsets=[0x0B])
    img, v = load("S02_multi"); bo = v.backup_boot_offset(); img[bo:bo + 512] = bytes(512)
    save("B03_backup_boot_zeroed", "S02_multi", img, "last sector (backup boot) zeroed", "boot", offsets=[bo])
    img, v = load("S02_multi"); bo = v.backup_boot_offset(); img[0:512] = bytes(512); img[bo:bo + 512] = bytes(512)
    save("B04_both_boot_zeroed", "S02_multi", img, "primary and backup boot zeroed", "boot", offsets=[0, bo])
    img, v = load("S02_multi"); struct.pack_into("<Q", img, 0x48, 0x1122334455667788)
    save("B05_serial_changed", "S02_multi", img, "primary volume serial changed (backup not)", "boot", offsets=[0x48])
    img, v = load("S02_multi"); struct.pack_into("<Q", img, 0x30, v.boot.mft_lcn + 1)
    save("B06_mft_lcn_off_by_one", "S02_multi", img, "primary BPB $MFT LCN + 1", "boot", offsets=[0x30])

    # ---- MFT record fixups ---------------------------------------------------
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")
    img[o + 1022:o + 1024] = b"\x00\x00" if img[o + 1022:o + 1024] != b"\x00\x00" else b"\x01\x00"
    save("F01_user_record_fixup_broken", "S02_multi", img, f"record {n} (readme.txt): 2nd sector-end word != USN",
         "mft-fixup", False, [o + 1022])
    img, v = load("S02_multi"); o, raw = v.raw_record(0)
    img[o + 510:o + 512] = bytes((img[o + 510] ^ 0xFF, img[o + 511]))
    save("F02_mft_record0_fixup_broken", "S02_multi", img, "record 0 ($MFT): 1st sector-end word != USN",
         "mft-fixup", False, [o + 510])
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")
    usa = L.u16(img, o + 4); struct.pack_into("<H", img, o + usa, (L.u16(img, o + usa) + 1) & 0xFFFF)
    save("F03_user_record_usn_changed", "S02_multi", img, f"record {n}: USN in USA incremented, sector ends unchanged",
         "mft-fixup", False, [o + usa])
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")

    def si_flags(mem, rec):
        a = attr(rec, 0x10)
        struct.pack_into("<I", mem, a.off + a.value_off + 0x20, 0x2 | 0x20)  # hidden|archive
    edit_record(img, v, n, si_flags, reprotect=True)
    save("F04_user_si_flags_reprotected", "S02_multi", img, f"record {n}: $STANDARD_INFORMATION attrs=hidden|archive, fixups rebuilt",
         "mft-metadata", True, [o])
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")
    img[o:o + 4] = b"BAAD"
    save("F06_user_record_magic_BAAD", "S02_multi", img, f"record {n}: magic FILE -> BAAD", "mft-record", None, [o])
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")
    struct.pack_into("<H", img, o + 6, 0x40)
    save("F07_user_record_usa_count_invalid", "S02_multi", img, f"record {n}: USA count 3 -> 0x40 (beyond the record)",
         "mft-fixup", False, [o + 6])
    LONG = "N" * 255
    img, v = load("S09_names"); n, o, r = find_record(v, LONG)
    usa = L.u16(img, o + 4)
    img[o + usa + 2] ^= 0xFF                                   # saved word for stride 1
    save("F08_long_record_saved_word_changed", "S09_names", img,
         f"record {n} (255-char name, bytes_in_use={r['bytes_in_use']:#x}): USA saved word for stride 1 changed; "
         "sector-end word still == USN", "mft-fixup", False, [o + usa + 2])
    img, v = load("S09_names"); n, o, r = find_record(v, LONG)
    img[o + 510] ^= 0xFF                                       # on-disk sector-end word != USN
    save("F09_long_record_sector_end_broken", "S09_names", img,
         f"record {n} (255-char name): on-disk end-of-stride-1 word != USN; USA saved word intact",
         "mft-fixup", False, [o + 510])

    # ---- $MFTMirr ------------------------------------------------------------
    img, v = load("S02_multi"); mo = v.mirror_offset()
    raw = bytes(img[mo + 1024 * 3:mo + 1024 * 4])        # mirror copy of record 3 ($Volume)
    mem = bytearray(L.fixup_strip(raw)); rec = L.parse_record(bytes(mem))
    a = attr(rec, 0x10); struct.pack_into("<Q", mem, a.off + a.value_off + 0x18, 0x01D0000000000000)
    img[mo + 3072:mo + 4096] = L.fixup_protect(bytes(mem), new_usn=L.u16(raw, L.u16(raw, 4)))
    save("M01_mftmirr_differs", "S02_multi", img, "mirror copy of record 3: $SI access time changed (valid fixups)",
         "mftmirr", True, [mo + 3072])

    # ---- attributes ----------------------------------------------------------
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")

    def fn_parent(mem, rec):
        a = attr(rec, 0x30)
        struct.pack_into("<Q", mem, a.off + a.value_off, (1 << 48) | 7)   # parent = $Boot
    edit_record(img, v, n, fn_parent)
    save("A01_filename_parent_wrong", "S02_multi", img, f"record {n}: $FILE_NAME parent -> record 7 ($Boot)", "attribute", True, [o])
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")

    def len_big(mem, rec):
        a = attr(rec, 0x80)
        struct.pack_into("<I", mem, a.off + 4, a.length + 0x200)
    edit_record(img, v, n, len_big)
    save("A02_attr_length_too_big", "S02_multi", img, f"record {n}: $DATA attribute length +0x200", "attribute", True, [o])
    img, v = load("S02_multi"); n, o, r = find_record(v, "c.bin")

    def runs_oob(mem, rec):
        a = attr(rec, 0x80)
        p = a.off + a.runs_off
        h = mem[p]; ln, lo = h & 0xF, h >> 4
        struct.pack_into("<I", mem, p + 1 + ln, 0)              # clear old offset bytes (<= 4)
        mem[p + 1 + ln:p + 1 + ln + lo] = (0x7FFF).to_bytes(lo, "little") if lo >= 2 else b"\x7f"
    edit_record(img, v, n, runs_oob)
    save("A03_runlist_out_of_volume", "S02_multi", img, f"record {n} (c.bin): first run LCN -> far beyond volume", "attribute", True, [o])
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")

    def biu(mem, rec):
        struct.pack_into("<I", mem, 0x18, L.u32(mem, 0x18) + 0x40)
    edit_record(img, v, n, biu)
    save("A04_bytes_in_use_wrong", "S02_multi", img, f"record {n}: bytes-in-use +0x40", "mft-header", True, [o])
    img, v = load("S02_multi"); n, o, r = find_record(v, "readme.txt")

    def fn_null(mem, rec):
        a = attr(rec, 0x30)
        mem[a.off + a.value_off + 0x42] = 0
        mem[a.off + a.value_off + 0x43] = 0
    edit_record(img, v, n, fn_null)
    save("A05_filename_has_nul", "S02_multi", img, f"record {n}: first UTF-16 char of $FILE_NAME = U+0000", "attribute", True, [o])

    # ---- directory index (INDX) ---------------------------------------------
    img, v = load("S03_index_alloc"); n, o, r = find_record(v, "many")
    ia = attr(r, 0xA0, "$I30"); lcn = ia.runs[0][1]; io = lcn * v.boot.cluster
    ok, why = L.fixup_check(img[io:io + v.boot.index_record_size])
    img2 = bytearray(img); img2[io + 1022:io + 1024] = bytes((img2[io + 1022] ^ 0xFF, img2[io + 1023]))
    save("I01_indx_fixup_broken", "S03_index_alloc", img2, f"dir 'many' (rec {n}) INDX block @lcn {lcn}: 2nd sector-end word != USN "
         f"(before: {why})", "index-fixup", False, [io + 1022])
    img3 = bytearray(img); mem = bytearray(L.fixup_strip(bytes(img3[io:io + 4096])))
    eo = 0x18 + L.u32(mem, 0x18)                               # first index entry
    nm = eo + 0x10 + 0x42                                      # its $FILE_NAME name, 1st char
    before = bytes(mem[nm:nm + 2]).decode("utf-16-le")
    mem[nm:nm + 2] = "z".encode("utf-16-le")
    usn = L.u16(img3, io + L.u16(img3, io + 4))
    img3[io:io + 4096] = L.fixup_protect(bytes(mem), new_usn=usn)
    save("I02_indx_first_key_changed", "S03_index_alloc", img3,
         f"INDX: first entry's name first char {before!r} -> 'z' (sort order + key/record mismatch; fixups rebuilt)",
         "index", True, [io + nm])
    img4 = bytearray(img); usa = L.u16(img4, io + 4)
    img4[io + usa + 2] ^= 0xFF
    save("I03_indx_saved_word_changed", "S03_index_alloc", img4, "INDX: USA saved word for stride 1 changed",
         "index-fixup", False, [io + usa + 2])
    img5 = bytearray(img); struct.pack_into("<H", img5, io + 6, 0x80)
    save("I04_indx_usa_count_invalid", "S03_index_alloc", img5, "INDX: USA count 9 -> 0x80 (beyond the block)",
         "index-fixup", False, [io + 6])

    # ---- $Secure / $Bitmap / $Volume / $UpCase -------------------------------
    img, v = load("S02_multi"); o, r = v.record(9)
    so = attr(r, 0x80, "$SDS").runs[0][1] * v.boot.cluster
    struct.pack_into("<I", img, so, L.u32(img, so) ^ 0x1)
    save("S01_secure_sds_hash", "S02_multi", img, "$Secure:$SDS first descriptor header hash ^= 1", "secure", None, [so])
    img, v = load("S02_multi"); o, r = v.record(6)
    bo2 = attr(r, 0x80).runs[0][1] * v.boot.cluster
    img[bo2] ^= 0x01                                           # cluster 0 (boot) marked free
    save("V01_bitmap_bit_cleared", "S02_multi", img, "$Bitmap: bit for cluster 0 cleared", "bitmap", None, [bo2])
    img, v = load("S02_multi"); n = 3

    def dirty(mem, rec):
        a = attr(rec, 0x70)
        struct.pack_into("<H", mem, a.off + a.value_off + 0x0A, L.u16(mem, a.off + a.value_off + 0x0A) | 0x0001)
    o3 = edit_record(img, v, 3, dirty)
    mo = v.mirror_offset(); img[mo + 3072:mo + 4096] = img[o3:o3 + 1024]       # keep mirror consistent
    save("V02_volume_dirty", "S02_multi", img, "$Volume $VOLUME_INFORMATION flags |= dirty (mirror updated)", "volume", True, [o3])
    img, v = load("S02_multi"); o, r = v.record(10)
    uo = attr(r, 0x80).runs[0][1] * v.boot.cluster + 2 * ord("a")
    struct.pack_into("<H", img, uo, ord("Z"))
    save("V03_upcase_entry_changed", "S02_multi", img, "$UpCase['a'] = 'Z'", "upcase", None, [uo])

    json.dump(exps, open(os.path.join(out, "experiments.json"), "w"), indent=1)
    print(f"wrote {len(exps)} variants to {out}")


if __name__ == "__main__":
    main()
