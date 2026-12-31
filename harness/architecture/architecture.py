"""Architecture-specific interpretation kept separate from generic ELF parsing."""
from __future__ import annotations
from dataclasses import replace
import struct
try:
    from .elf import ElfError, ElfInfo
except ImportError:
    from elf import ElfError, ElfInfo

_MIPS_ISA_FLAGS = {
    0x50000000: "mips32r1", 0x70000000: "mips32r2", 0x90000000: "mips32r6",
    0x60000000: "mips64", 0x80000000: "mips64r2", 0xA0000000: "mips64r6",
}
_MIPS_ISA_ABI_FLAGS = {
    "mips32r1": (32, 1), "mips32r2": (32, 2), "mips32r6": (32, 6),
    "mips64": (64, 0), "mips64r2": (64, 2), "mips64r6": (64, 6),
}
_MIPS_FP_ABIS = {0: "any", 1: "double", 2: "single", 3: "soft", 4: "old64", 5: "fpxx", 6: "fp64", 7: "fp64a"}
_EF_MIPS_ARCH_MASK = 0xF0000000
_EF_MIPS_ABI_MASK = 0x0000F000
_EF_MIPS_ABI2 = 0x00000020
_EF_MIPS_FP64 = 0x00000200
_EF_MIPS_ABI_ON32 = 0x00000040
_EF_MIPS_32BITMODE = 0x00000100
_EF_MIPS_NAN2008 = 0x00000400
_EF_MIPS_VALID_COMMON = 0x00000007  # NOREORDER, PIC, CPIC; other low bits are surfaced as unsupported.
_EF_ARM_EABIMASK = 0xFF000000
_EF_ARM_FLOAT_ABI_MASK = 0x600
_EF_ARM_FLOAT_HARD = 0x400
_EF_ARM_FLOAT_SOFT = 0x200
_PT_MIPS_ABIFLAGS = 0x70000003
_MIPS_ABI_FLAGS1_ODDSPREG = 0x00000001

def _mips_interpret(info: ElfInfo) -> ElfInfo:
    flags = info.flags
    reasons: list[str] = []
    eflags_ase = flags & 0x0F000000
    if eflags_ase:
        reasons.append(f"MIPS ASE e_flags 0x{eflags_ase:08x} are not execution-validated")
    isa_flags = flags & _EF_MIPS_ARCH_MASK
    isa = _MIPS_ISA_FLAGS.get(isa_flags)
    if isa is None:
        reasons.append(f"unrecognized MIPS ISA e_flags 0x{isa_flags:08x}")
    abi_bits = flags & _EF_MIPS_ABI_MASK
    if flags & _EF_MIPS_ABI2:
        if abi_bits:
            raise ElfError("contradictory MIPS ABI e_flags")
        abi = "n32"
    else:
        abi = {0x0000:"unspecified",0x1000:"o32",0x2000:"o64",0x3000:"eabi32",0x4000:"eabi64"}.get(abi_bits)
        if abi is None:
            reasons.append(f"unrecognized MIPS ABI e_flags 0x{abi_bits:04x}")

    records = [p for p in info.program_headers if p.type == _PT_MIPS_ABIFLAGS]
    if len(records) > 1:
        raise ElfError("duplicate MIPS ABI flags structures")
    gpr = cpr1 = cpr2 = flags1 = flags2 = None
    isa_ext = ases = None
    fp_abi: str | None = None
    present = bool(records)
    if records:
        segment = records[0]
        if segment.filesz != 24 or segment.offset > len(info._data) or 24 > len(info._data) - segment.offset:
            raise ElfError("truncated or malformed MIPS ABI flags structure")
        version, level, revision, gpr, cpr1, cpr2, fp_code, isa_ext, ases, flags1, flags2 = struct.unpack_from(
            ("<" if info.endianness == "little" else ">") + "HBBBBBBIIII", info._data, segment.offset)
        if version != 0:
            raise ElfError(f"unsupported MIPS ABI flags version {version}")
        if any(value not in (0, 1, 2) for value in (gpr, cpr1, cpr2)):
            raise ElfError("malformed MIPS ABI register-size metadata")
        if isa is not None and _MIPS_ISA_ABI_FLAGS[isa] != (level, revision):
            raise ElfError("MIPS e_flags and ABI flags ISA metadata disagree")
        if isa is None:
            reasons.append("MIPS ABI-flags ISA cannot resolve an unknown e_flags ISA")
        else:
            if level not in (32, 64) or revision not in range(0, 7):
                raise ElfError("malformed MIPS ABI-flags ISA level/revision")
        if isa_ext:
            reasons.append(f"MIPS ISA extension value {isa_ext} is not execution-validated")
        if ases:
            reasons.append(f"MIPS ASE flags 0x{ases:08x} are not execution-validated")
        if flags1 & ~_MIPS_ABI_FLAGS1_ODDSPREG:
            reasons.append(f"MIPS ABI flags1 bits 0x{flags1:08x} are not execution-validated")
        if flags2:
            reasons.append(f"MIPS ABI flags2 bits 0x{flags2:08x} are not execution-validated")
        fp_abi = _MIPS_FP_ABIS.get(fp_code)
        if fp_abi is None:
            reasons.append(f"MIPS FP ABI value {fp_code} is unrecognized")
        if flags & _EF_MIPS_FP64 and fp_abi not in ("fp64", "fp64a"):
            raise ElfError("contradictory MIPS FP64 e_flags and ABI-flags metadata")
        # ABI flags do not carry the ELF ABI name; preserve both sources rather than guessing one from the other.
        if abi in ("o32", "eabi32") and gpr == 2:
            raise ElfError("MIPS 32-bit ABI contradicts 64-bit GPR metadata")
        if abi in ("o64", "eabi64", "n32") and gpr == 1:
            raise ElfError("MIPS 64-bit ABI contradicts 32-bit GPR metadata")
    else:
        reasons.append("MIPS ABI-flags structure is absent; floating-point ABI is not inferred")

    known_mask = (_EF_MIPS_ARCH_MASK | _EF_MIPS_ABI_MASK | _EF_MIPS_ABI2 | _EF_MIPS_FP64 |
                  _EF_MIPS_ABI_ON32 | _EF_MIPS_32BITMODE | _EF_MIPS_NAN2008 |
                  _EF_MIPS_VALID_COMMON | 0x0F000000)
    unknown = flags & ~known_mask
    if unknown:
        reasons.append(f"MIPS e_flags bits 0x{unknown:08x} are not execution-validated")
    # Specific ABI mode/ISA bits are deliberately not masked away.
    special = flags & (_EF_MIPS_ABI_ON32 | _EF_MIPS_32BITMODE | _EF_MIPS_NAN2008)
    if special:
        reasons.append(f"unsupported MIPS ABI/ISA e_flags 0x{special:08x}")
    return replace(info, abi=abi, isa=isa, float_abi=fp_abi,
                   mips_gpr_size=gpr, mips_cpr1_size=cpr1, mips_cpr2_size=cpr2,
                   mips_eflags_ase=eflags_ase, mips_isa_ext=isa_ext, mips_ases=ases,
                   mips_flags1=flags1, mips_flags2=flags2,
                   mips_abi_flags_present=present,
                   identification_reasons=tuple(dict.fromkeys(reasons)))


def unsupported_identification_reasons(info: ElfInfo, profile: dict) -> tuple[str, ...]:
    """Return metadata blockers after profile-specific, exact MIPS ASE validation."""
    reasons = list(info.identification_reasons)
    validated = profile.get("validated_mips_ases")
    if validated and info.machine == 8:
        actual = {
            "eflags": info.mips_eflags_ase,
            "isa_extension": info.mips_isa_ext,
            "abi_flags": info.mips_ases,
        }
        if all(actual.get(key) == value for key, value in validated.items()):
            reasons = [reason for reason in reasons
                       if not reason.startswith(("MIPS ASE e_flags ", "MIPS ASE flags "))]
    return tuple(reasons)

def interpret_architecture(info: ElfInfo) -> ElfInfo:
    """Attach architecture and ABI interpretation to a validated generic ELF."""
    if info.machine == 8:
        return _mips_interpret(info)
    if info.machine == 40:
        eabi_bits = info.flags & _EF_ARM_EABIMASK
        arm_eabi = (eabi_bits >> 24) if eabi_bits else None
        float_bits = info.flags & _EF_ARM_FLOAT_ABI_MASK
        float_abi = {0:"unspecified",_EF_ARM_FLOAT_SOFT:"soft",_EF_ARM_FLOAT_HARD:"hard"}.get(float_bits, "unknown")
        abi = f"eabi{arm_eabi}" if arm_eabi is not None else None
        reasons = () if arm_eabi in (5,) and float_abi != "unknown" else ("ARM ABI/float flags are not execution-validated",)
        return replace(info, abi=abi, arm_eabi=arm_eabi, float_abi=float_abi,
                       identification_reasons=reasons)
    return info