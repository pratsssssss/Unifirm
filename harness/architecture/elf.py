"""Architecture-neutral ELF parsing with strict bounds and table validation."""
from __future__ import annotations
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
import struct
from typing import Any

class ElfError(ValueError):
    """The input is not a structurally usable ELF file."""

class UnsupportedElfError(ElfError):
    """Compatibility exception for callers that explicitly reject features."""

@dataclass(frozen=True)
class ProgramHeader:
    type: int
    flags: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int

@dataclass(frozen=True)
class SectionHeader:
    name_offset: int
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int
    name: str = ""

@dataclass(frozen=True)
class ElfInfo:
    elf_class: int
    endianness: str
    file_type: int
    machine: int
    machine_name: str
    abi: str | None = None
    isa: str | None = None
    float_abi: str | None = None
    arm_eabi: int | None = None
    interpreter: str | None = None
    flags: int = 0
    entry: int = 0
    osabi: int = 0
    abi_version: int = 0
    header_version: int = 1
    header_size: int = 0
    phoff: int = 0
    shoff: int = 0
    phentsize: int = 0
    phnum: int = 0
    shentsize: int = 0
    shnum: int = 0
    shstrndx: int = 0
    program_headers: tuple[ProgramHeader, ...] = ()
    section_headers: tuple[SectionHeader, ...] = ()
    dynamic_entries: tuple[tuple[int, int], ...] = ()
    dynamic_needed: tuple[str, ...] = ()
    dynamic_search_paths: tuple[str, ...] = ()
    has_dynamic_segment: bool = False
    has_dynamic_section: bool = False
    has_dynamic_dependencies: bool = False
    has_dynamic_metadata: bool = False
    mips_gpr_size: int | None = None
    mips_cpr1_size: int | None = None
    mips_cpr2_size: int | None = None
    mips_eflags_ase: int | None = None
    mips_isa_ext: int | None = None
    mips_ases: int | None = None
    mips_flags1: int | None = None
    mips_flags2: int | None = None
    mips_abi_flags_present: bool | None = None
    identification_reasons: tuple[str, ...] = ()
    _data: bytes = field(default=b"", repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result.pop("_data", None)
        return result

_MACHINES = {3: "x86", 8: "mips", 40: "arm", 62: "x86_64", 183: "aarch64"}
_PT_LOAD, _PT_DYNAMIC, _PT_INTERP, _PT_PHDR = 1, 2, 3, 6
_PT_MIPS_ABIFLAGS = 0x70000003
_SHT_NULL, _SHT_STRTAB, _SHT_DYNAMIC, _SHT_NOBITS = 0, 3, 6, 8
_SHN_UNDEF, _SHN_XINDEX, _PN_XNUM, _SHN_LORESERVE = 0, 0xFFFF, 0xFFFF, 0xFF00
_DT_NULL, _DT_NEEDED, _DT_STRTAB, _DT_STRSZ = 0, 1, 5, 10
_STRING_DYN_TAGS = {1, 14, 15, 29}  # NEEDED, SONAME, RPATH, RUNPATH

def _unpack(fmt: str, data: bytes, offset: int, what: str) -> tuple[Any, ...]:
    size = struct.calcsize(fmt)
    if offset < 0 or offset > len(data) or size > len(data) - offset:
        raise ElfError(f"truncated or out-of-range ELF {what}")
    return struct.unpack_from(fmt, data, offset)

def _table_in_bounds(offset: int, count: int, entry_size: int, file_size: int, label: str) -> None:
    if count == 0:
        if offset != 0:
            raise ElfError(f"ELF without {label} must have a zero offset")
        return
    if offset <= 0 or entry_size <= 0 or offset > file_size or count > (file_size - offset) // entry_size:
        raise ElfError(f"invalid or out-of-bounds ELF {label} table")

def _dynamic_metadata(data: bytes, endian: str, is_64: bool,
                      phdrs: tuple[ProgramHeader, ...]) -> tuple[tuple[tuple[int, int], ...], tuple[str, ...], tuple[str, ...]]:
    segments = [p for p in phdrs if p.type == _PT_DYNAMIC]
    if len(segments) > 1:
        raise ElfError("duplicate PT_DYNAMIC segments")
    if not segments:
        return (), (), ()
    p = segments[0]
    entry_size = 16 if is_64 else 8
    if p.filesz == 0 or p.filesz % entry_size:
        raise ElfError("malformed PT_DYNAMIC table size")
    fmt = endian + ("qQ" if is_64 else "iI")
    entries: list[tuple[int, int]] = []
    terminated = False
    for pos in range(p.offset, p.offset + p.filesz, entry_size):
        tag, value = _unpack(fmt, data, pos, "dynamic entry")
        if tag == _DT_NULL:
            terminated = True
            break
        entries.append((tag, value))
    if not terminated:
        raise ElfError("unterminated PT_DYNAMIC table")
    tags: dict[int, list[int]] = {}
    for tag, value in entries:
        tags.setdefault(tag, []).append(value)
    if len(tags.get(_DT_STRTAB, [])) > 1 or len(tags.get(_DT_STRSZ, [])) > 1:
        raise ElfError("duplicate DT_STRTAB or DT_STRSZ entries")
    strings: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    if any(tag in tags for tag in _STRING_DYN_TAGS):
        if len(tags.get(_DT_STRTAB, [])) != 1 or len(tags.get(_DT_STRSZ, [])) != 1:
            raise ElfError("dynamic string tags require one DT_STRTAB and DT_STRSZ")
        str_vaddr, str_size = tags[_DT_STRTAB][0], tags[_DT_STRSZ][0]
        if str_size == 0:
            raise ElfError("empty dynamic string table")
        load_matches = [load for load in phdrs if load.type == _PT_LOAD and
                        load.vaddr <= str_vaddr and
                        str_vaddr - load.vaddr <= load.filesz and
                        str_size <= load.filesz - (str_vaddr - load.vaddr)]
        if len(load_matches) != 1:
            raise ElfError("DT_STRTAB is not contained in exactly one file-backed PT_LOAD")
        load = load_matches[0]
        start = load.offset + (str_vaddr - load.vaddr)
        table = data[start:start + str_size]
        decoded: list[str] = []
        search_paths: list[str] = []
        for tag, value in entries:
            if tag not in _STRING_DYN_TAGS:
                continue
            if value >= len(table):
                raise ElfError("dynamic string offset exceeds DT_STRSZ")
            end = table.find(b"\0", value)
            if end < 0:
                raise ElfError("unterminated dynamic string")
            try:
                item = table[value:end].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ElfError("invalid UTF-8 dynamic string") from exc
            if tag == _DT_NEEDED:
                decoded.append(item)
            elif tag in (15, 29):
                search_paths.append(item)
        strings, paths = tuple(decoded), tuple(search_paths)
    return tuple(entries), strings, paths

def parse_elf(path: str | Path) -> ElfInfo:
    """Parse generic ELF fields without interpreting architecture-specific flags."""
    target = Path(path)
    try:
        data = target.read_bytes()
    except OSError as exc:
        raise ElfError(f"cannot read {target}: {exc}") from exc
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ElfError(f"{target} is not an ELF file")
    elf_class, encoding, ident_version = data[4], data[5], data[6]
    if elf_class not in (1, 2):
        raise ElfError(f"unsupported ELF class {elf_class}")
    if encoding not in (1, 2):
        raise ElfError(f"unsupported ELF byte order {encoding}")
    if ident_version != 1:
        raise ElfError(f"unsupported ELF identification version {ident_version}")
    endian, endian_name = ("<", "little") if encoding == 1 else (">", "big")
    if elf_class == 1:
        header_fmt, expected_ehsize, expected_phentsize, expected_shentsize = endian + "HHIIIIIHHHHHH", 52, 32, 40
        ph_fmt, sh_fmt = endian + "IIIIIIII", endian + "IIIIIIIIII"
        is_64 = False
    else:
        header_fmt, expected_ehsize, expected_phentsize, expected_shentsize = endian + "HHIQQQIHHHHHH", 64, 56, 64
        ph_fmt, sh_fmt = endian + "IIQQQQQQ", endian + "IIQQQQIIQQ"
        is_64 = True
    fields = _unpack(header_fmt, data, 16, "header")
    (file_type, machine, version, entry, phoff, shoff, flags, ehsize,
     phentsize, raw_phnum, shentsize, raw_shnum, raw_shstrndx) = fields
    if version != 1:
        raise ElfError(f"unsupported ELF header version {version}")
    if ehsize != expected_ehsize:
        raise ElfError(f"invalid ELF header size {ehsize}; expected {expected_ehsize}")
    osabi, abi_version = data[7], data[8]
    extended_phnum_requested = raw_phnum == _PN_XNUM

    sections: list[SectionHeader] = []
    if shoff == 0:
        if raw_shnum != 0 or raw_shstrndx not in (0, _SHN_UNDEF):
            raise ElfError("ELF section counts require a section-header table")
        if shentsize not in (0, expected_shentsize):
            raise ElfError("invalid ELF section-header entry size")
        if extended_phnum_requested:
            raise ElfError("extended program-header numbering requires section header zero")
        shnum, shstrndx = 0, 0
        sh0 = None
    else:
        if shoff < expected_ehsize:
            raise ElfError("ELF section-header offset overlaps the ELF header")
        if shentsize != expected_shentsize:
            raise ElfError("invalid ELF section-header entry size")
        sh0_values = _unpack(sh_fmt, data, shoff, "section header zero")
        if sh0_values[1] != _SHT_NULL:
            raise ElfError("section header zero must have SHT_NULL type")
        if raw_shnum == 0:
            shnum = sh0_values[5]
            if shnum < _SHN_LORESERVE:
                raise ElfError("invalid extended ELF section count")
        else:
            shnum = raw_shnum
        shstrndx = sh0_values[6] if raw_shstrndx == _SHN_XINDEX else raw_shstrndx
        if raw_shstrndx == _SHN_XINDEX and shstrndx < _SHN_LORESERVE:
            raise ElfError("invalid extended section-name string-table index")
        if shstrndx != _SHN_UNDEF and shstrndx >= shnum:
            raise ElfError("ELF section-name string-table index is out of range")
        actual_phnum = sh0_values[7] if raw_phnum == _PN_XNUM else raw_phnum
        if raw_phnum == _PN_XNUM and actual_phnum < _PN_XNUM:
            raise ElfError("invalid extended ELF program-header count")
        _table_in_bounds(shoff, shnum, shentsize, len(data), "section-header")
        for index in range(shnum):
            v = _unpack(sh_fmt, data, shoff + index * shentsize, f"section header {index}")
            if is_64:
                name, stype, sflags, addr, offset, size, link, info, align, entsize = v
            else:
                name, stype, sflags, addr, offset, size, link, info, align, entsize = v
            if stype != _SHT_NOBITS and stype != _SHT_NULL and (offset > len(data) or size > len(data) - offset):
                raise ElfError(f"ELF section {index} is outside the file")
            if align not in (0, 1) and align & (align - 1):
                raise ElfError(f"ELF section {index} has invalid alignment")
            if link >= shnum and link != 0:
                raise ElfError(f"ELF section {index} has out-of-range sh_link")
            sections.append(SectionHeader(name, stype, sflags, addr, offset, size, link, info, align, entsize))
        raw_phnum = actual_phnum
        shstr_section = sections[shstrndx] if shstrndx else None
        if shstr_section is not None:
            if shstr_section.type != _SHT_STRTAB:
                raise ElfError("ELF section-name table is not SHT_STRTAB")
            names = data[shstr_section.offset:shstr_section.offset + shstr_section.size]
            named: list[SectionHeader] = []
            for index, section in enumerate(sections):
                if section.name_offset >= len(names) and section.name_offset != 0:
                    raise ElfError(f"ELF section {index} name offset is out of range")
                end = names.find(b"\0", section.name_offset)
                if end < 0:
                    raise ElfError(f"ELF section {index} name is unterminated")
                try:
                    name = names[section.name_offset:end].decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise ElfError(f"ELF section {index} name is not UTF-8") from exc
                named.append(replace(section, name=name))
            sections = named
    if not sections and shoff != 0:
        raise ElfError("ELF has an invalid empty section-header table")
    phnum = raw_phnum
    if shoff == 0:
        actual_phnum = phnum
    if phnum == 0:
        if phoff != 0:
            raise ElfError("ELF without program headers must have e_phoff equal to zero")
        if phentsize not in (0, expected_phentsize):
            raise ElfError("invalid ELF program-header entry size")
    else:
        if phoff < expected_ehsize:
            raise ElfError("ELF program-header offset overlaps the ELF header")
        if phentsize != expected_phentsize:
            raise ElfError("invalid ELF program-header entry size")
        _table_in_bounds(phoff, phnum, phentsize, len(data), "program-header")

    phdrs: list[ProgramHeader] = []
    interp: str | None = None
    interp_count = 0
    phdr_count = 0
    table_size = phnum * phentsize
    for index in range(phnum):
        v = _unpack(ph_fmt, data, phoff + index * phentsize, f"program header {index}")
        if is_64:
            ptype, pflags, poff, vaddr, paddr, filesz, memsz, align = v
        else:
            ptype, poff, vaddr, paddr, filesz, memsz, pflags, align = v
        if poff > len(data) or filesz > len(data) - poff:
            raise ElfError(f"ELF program segment {index} is outside the file")
        if ptype != 0 and memsz < filesz:
            raise ElfError(f"ELF program segment {index} has p_memsz smaller than p_filesz")
        if align not in (0, 1) and (align & (align - 1) or (poff - vaddr) % align):
            raise ElfError(f"ELF program segment {index} has invalid alignment")
        if vaddr + memsz > (1 << (64 if is_64 else 32)):
            raise ElfError(f"ELF program segment {index} virtual range overflows")
        item = ProgramHeader(ptype, pflags, poff, vaddr, paddr, filesz, memsz, align)
        phdrs.append(item)
        if ptype == _PT_INTERP:
            interp_count += 1
            if interp_count > 1:
                raise ElfError("duplicate PT_INTERP segments")
            if filesz < 2:
                raise ElfError("invalid ELF interpreter segment")
            raw_interp = data[poff:poff + filesz]
            terminator = raw_interp.find(b"\0")
            if terminator <= 0 or any(raw_interp[terminator + 1:]):
                raise ElfError("malformed or unterminated ELF interpreter")
            try:
                interp = raw_interp[:terminator].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ElfError("non-ASCII ELF interpreter") from exc
            interp_path = Path(interp)
            if not interp_path.is_absolute() or ".." in interp_path.parts:
                raise ElfError("unsafe ELF interpreter path")
        if ptype == _PT_PHDR:
            phdr_count += 1
            if phdr_count > 1 or poff != phoff or filesz < table_size or memsz < table_size:
                raise ElfError("invalid PT_PHDR segment")
    if interp is not None and not any(p.type == _PT_DYNAMIC for p in phdrs):
        raise ElfError("PT_INTERP exists without PT_DYNAMIC")

    dyn_entries, needed, search_paths = _dynamic_metadata(data, endian, is_64, tuple(phdrs))
    has_dynamic_segment = any(p.type == _PT_DYNAMIC for p in phdrs)
    has_dynamic_section = any(s.type == _SHT_DYNAMIC for s in sections)
    has_dynamic_metadata = has_dynamic_segment or has_dynamic_section or bool(dyn_entries)
    dynamic_sections = [section for section in sections if section.type == _SHT_DYNAMIC]
    if len(dynamic_sections) > 1:
        raise ElfError("duplicate SHT_DYNAMIC sections")
    if dynamic_sections and not has_dynamic_segment:
        raise ElfError("SHT_DYNAMIC exists without PT_DYNAMIC")
    if dynamic_sections:
        section = dynamic_sections[0]
        if section.entsize != (16 if is_64 else 8) or section.size % section.entsize:
            raise ElfError("malformed SHT_DYNAMIC entry size")
        if section.link >= len(sections) or sections[section.link].type != _SHT_STRTAB:
            raise ElfError("SHT_DYNAMIC does not link to a string table")
        segment = next(p for p in phdrs if p.type == _PT_DYNAMIC)
        if (section.offset, section.size) != (segment.offset, segment.filesz):
            raise ElfError("SHT_DYNAMIC and PT_DYNAMIC ranges disagree")
    return ElfInfo(
        elf_class=32 if elf_class == 1 else 64, endianness=endian_name,
        file_type=file_type, machine=machine, machine_name=_MACHINES.get(machine, f"machine-{machine}"),
        interpreter=interp, flags=flags, entry=entry, osabi=osabi, abi_version=abi_version,
        header_version=version, header_size=ehsize, phoff=phoff, shoff=shoff,
        phentsize=phentsize, phnum=phnum, shentsize=shentsize, shnum=shnum, shstrndx=shstrndx,
        program_headers=tuple(phdrs), section_headers=tuple(sections),
        dynamic_entries=dyn_entries, dynamic_needed=needed, dynamic_search_paths=search_paths,
        has_dynamic_segment=has_dynamic_segment, has_dynamic_section=has_dynamic_section,
        has_dynamic_dependencies=bool(needed), has_dynamic_metadata=has_dynamic_metadata,
        _data=data)

def identify_elf(path: str | Path) -> ElfInfo:
    """Compatibility API: parse ELF and apply architecture-specific interpretation."""
    from architecture import interpret_architecture
    return interpret_architecture(parse_elf(path))