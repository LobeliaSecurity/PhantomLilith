from __future__ import annotations

import ctypes
from dataclasses import dataclass

from phantomlilith.defines import ContextFlags
from phantomlilith.structs.context import CONTEXT, AlignedContext, M128A

TRAP_FLAG = 0x100

_GPR_FIELDS = {
    "rax": "Rax",
    "rcx": "Rcx",
    "rdx": "Rdx",
    "rbx": "Rbx",
    "rsp": "Rsp",
    "rbp": "Rbp",
    "rsi": "Rsi",
    "rdi": "Rdi",
    "r8": "R8",
    "r9": "R9",
    "r10": "R10",
    "r11": "R11",
    "r12": "R12",
    "r13": "R13",
    "r14": "R14",
    "r15": "R15",
    "rip": "Rip",
}


class XmmRegister:
    def __init__(self, m128: M128A) -> None:
        self._m128 = m128

    @property
    def low(self) -> int:
        return int(self._m128.Low)

    @low.setter
    def low(self, value: int) -> None:
        self._m128.Low = value & 0xFFFFFFFFFFFFFFFF

    @property
    def high(self) -> int:
        return int(self._m128.High) & 0xFFFFFFFFFFFFFFFF

    @high.setter
    def high(self, value: int) -> None:
        self._m128.High = ctypes.c_longlong(value - (1 << 64) if value >= (1 << 63) else value).value

    @property
    def f32(self) -> float:
        raw = ctypes.c_uint32(self.low & 0xFFFFFFFF)
        return ctypes.c_float.from_buffer_copy(raw).value

    @f32.setter
    def f32(self, value: float) -> None:
        raw = ctypes.c_uint32.from_buffer_copy(ctypes.c_float(value))
        self.low = (self.low & ~0xFFFFFFFF) | raw.value

    @property
    def f64(self) -> float:
        raw = ctypes.c_uint64(self.low)
        return ctypes.c_double.from_buffer_copy(raw).value

    @f64.setter
    def f64(self, value: float) -> None:
        raw = ctypes.c_uint64.from_buffer_copy(ctypes.c_double(value))
        self.low = raw.value


class CpuContext:
    """Friendly wrapper around an AMD64 CONTEXT."""

    def __init__(self, raw: CONTEXT | None = None) -> None:
        if raw is None:
            aligned = AlignedContext()
            aligned.context.ContextFlags = ContextFlags.CONTEXT_ALL
            self._aligned = aligned
            self.raw = aligned.context
        else:
            self._aligned = None
            self.raw = raw

    def __getattr__(self, name: str):
        field = _GPR_FIELDS.get(name.lower())
        if field:
            return int(getattr(self.raw, field))
        raise AttributeError(name)

    def __setattr__(self, name: str, value) -> None:
        if name in {"_aligned", "raw"}:
            super().__setattr__(name, value)
            return
        field = _GPR_FIELDS.get(name.lower())
        if field:
            setattr(self.raw, field, int(value) & 0xFFFFFFFFFFFFFFFF)
            return
        super().__setattr__(name, value)

    @property
    def eflags(self) -> int:
        return int(self.raw.EFlags)

    @eflags.setter
    def eflags(self, value: int) -> None:
        self.raw.EFlags = int(value) & 0xFFFFFFFF

    def xmm(self, index: int) -> XmmRegister:
        if not 0 <= index <= 15:
            raise IndexError("XMM index must be 0-15")
        return XmmRegister(getattr(self.raw.u.struct, f"Xmm{index}"))

    def enable_trap_flag(self) -> None:
        self.raw.EFlags |= TRAP_FLAG

    def disable_trap_flag(self) -> None:
        self.raw.EFlags &= ~TRAP_FLAG

    def __repr__(self) -> str:
        return f"CpuContext(rip=0x{self.rip:X}, rax=0x{self.rax:X}, rsp=0x{self.rsp:X})"


PREFIXES = {
    0xF0,
    0xF2,
    0xF3,
    0x2E,
    0x36,
    0x3E,
    0x26,
    0x64,
    0x65,
    0x66,
    0x67,
}


@dataclass
class DecodedInstruction:
    length: int
    is_call: bool
    is_ret: bool
    is_jump: bool
    mem_access: str | None = None
    relative_target: int | None = None


def _modrm_len(data: bytes, offset: int, address_size_16: bool = False) -> int:
    if offset >= len(data):
        return 0
    modrm = data[offset]
    mod = modrm >> 6
    rm = modrm & 7
    length = 1
    if address_size_16:
        if mod == 1:
            length += 1
        elif mod == 2:
            length += 2
        elif mod == 0 and rm == 6:
            length += 2
        return length
    if rm == 4 and mod != 3:
        if offset + length >= len(data):
            return 0
        sib = data[offset + length]
        length += 1
        base = sib & 7
        if mod == 0 and base == 5:
            length += 4
    if mod == 1:
        length += 1
    elif mod == 2:
        length += 4
    elif mod == 0 and rm == 5:
        length += 4
    return length


def decode_x64(data: bytes) -> DecodedInstruction:
    """Return instruction length and coarse control-flow classification."""
    decoded = _decode_x64_raw(data)
    decoded.mem_access = _classify_mem_access(data, decoded)
    decoded.relative_target = _relative_displacement(data, decoded)
    return decoded


def _decode_x64_raw(data: bytes) -> DecodedInstruction:
    """Return instruction length and coarse control-flow classification."""
    if not data:
        raise ValueError("empty instruction buffer")
    i = 0
    operand16 = False
    address16 = False
    rex_w = False
    while i < len(data) and (data[i] in PREFIXES or 0x40 <= data[i] <= 0x4F):
        b = data[i]
        if b == 0x66:
            operand16 = True
        elif b == 0x67:
            address16 = True
        elif 0x40 <= b <= 0x4F:
            rex_w = bool(b & 0x08)
        i += 1
        if i > 15:
            break
    if i >= len(data):
        raise ValueError("truncated prefixes")
    op = data[i]
    i += 1
    is_call = False
    is_ret = False
    is_jump = False

    def need(n: int) -> None:
        nonlocal i
        if i + n > len(data):
            raise ValueError("truncated instruction")
        i += n

    def take_modrm(imm: int = 0) -> int:
        nonlocal i
        extra = _modrm_len(data, i, address16)
        if extra <= 0:
            raise ValueError("truncated ModRM")
        reg = (data[i] >> 3) & 7
        i += extra
        if i + imm > len(data):
            raise ValueError("truncated immediate")
        i += imm
        return reg

    if op == 0x0F:
        if i >= len(data):
            raise ValueError("truncated 0F opcode")
        op2 = data[i]
        i += 1
        if op2 in {
            0x05, 0x07, 0x08, 0x09, 0x0B, 0x0E, 0x30, 0x31, 0x32, 0x33, 0x34,
            0x35, 0x77, 0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA,
        }:
            pass
        elif 0x80 <= op2 <= 0x8F:
            is_jump = True
            need(4)
        else:
            imm = 1 if op2 in {0x70, 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6} else 0
            take_modrm(imm)
        return DecodedInstruction(i, is_call, is_ret, is_jump)

    if (
        op
        in {
            0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F,
            0x60, 0x61, 0x90, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xC3, 0xC9, 0xCB,
            0xCC, 0xCE, 0xCF, 0xF1, 0xF4, 0xF5, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD,
        }
        or 0x50 <= op <= 0x5F
        or 0x91 <= op <= 0x99
    ):
        if op in {0xC3, 0xCB}:
            is_ret = True
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op in {0xC2, 0xCA}:
        is_ret = True
        need(2)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op == 0xCD:
        need(1)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op == 0xE8:
        is_call = True
        need(4)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op == 0xE9:
        is_jump = True
        need(4)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op == 0xEB or 0x70 <= op <= 0x7F or 0xE0 <= op <= 0xE3:
        is_jump = True
        need(1)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op in {
        0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0x6A, 0xA8,
        0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xD4, 0xD5,
        0xE4, 0xE5, 0xE6, 0xE7,
    }:
        need(1)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op in {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0xA9}:
        need(2 if operand16 else 4)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if 0xB8 <= op <= 0xBF:
        need(8 if rex_w else (2 if operand16 else 4))
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op == 0x68:
        need(2 if operand16 else 4)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op == 0xC8:
        need(3)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op in {0xA0, 0xA1, 0xA2, 0xA3}:
        need(8)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op == 0xEA:
        is_jump = True
        need(6)
        return DecodedInstruction(i, is_call, is_ret, is_jump)
    if op == 0x9A:
        is_call = True
        need(6)
        return DecodedInstruction(i, is_call, is_ret, is_jump)

    imm = 0
    if op in {0x80, 0x82, 0x83, 0xC0, 0xC1, 0xC6, 0x6B}:
        imm = 1
    elif op in {0x81, 0xC7, 0x69}:
        imm = 2 if operand16 else 4
    if op in {
        0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x10, 0x11, 0x12, 0x13,
        0x18, 0x19, 0x1A, 0x1B, 0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B,
        0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B, 0x62, 0x63, 0x69, 0x6B,
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B,
        0x8C, 0x8D, 0x8E, 0x8F, 0xC0, 0xC1, 0xC4, 0xC5, 0xC6, 0xC7, 0xD0, 0xD1,
        0xD2, 0xD3, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF, 0xF6, 0xF7,
        0xFE, 0xFF,
    }:
        if i >= len(data):
            raise ValueError("truncated ModRM")
        reg = (data[i] >> 3) & 7
        if op == 0xFF and reg == 2:
            is_call = True
        if op == 0xFF and reg in {4, 5}:
            is_jump = True
        if op == 0xF6 and reg in {0, 1}:
            imm = 1
        if op == 0xF7 and reg in {0, 1}:
            imm = 2 if operand16 else 4
        take_modrm(imm)
        return DecodedInstruction(i, is_call, is_ret, is_jump)

    return DecodedInstruction(i, is_call, is_ret, is_jump)


def _skip_prefixes(data: bytes) -> tuple[int, bool, bool, bool]:
    i = 0
    operand16 = False
    address16 = False
    rex_w = False
    while i < len(data) and (data[i] in PREFIXES or 0x40 <= data[i] <= 0x4F):
        b = data[i]
        if b == 0x66:
            operand16 = True
        elif b == 0x67:
            address16 = True
        elif 0x40 <= b <= 0x4F:
            rex_w = bool(b & 0x08)
        i += 1
        if i > 15:
            break
    return i, operand16, address16, rex_w


def _signed_disp(data: bytes, offset: int, size: int) -> int | None:
    if offset + size > len(data):
        return None
    return int.from_bytes(data[offset : offset + size], "little", signed=True)


def _relative_displacement(data: bytes, decoded: DecodedInstruction) -> int | None:
    if not data:
        return None
    i, _operand16, address16, _rex_w = _skip_prefixes(data)
    if i >= len(data):
        return None
    op = data[i]
    i += 1
    if op in {0xE8, 0xE9}:
        return _signed_disp(data, i, 4)
    if op == 0xEB or 0x70 <= op <= 0x7F or 0xE0 <= op <= 0xE3:
        return _signed_disp(data, i, 1)
    if op == 0x0F and i < len(data) and 0x80 <= data[i] <= 0x8F:
        return _signed_disp(data, i + 1, 4)
    if i >= len(data):
        return None
    if op in {0x8D, 0x8B, 0x89, 0x3B, 0x39, 0x85, 0x01, 0x03, 0x29, 0x2B, 0x31, 0x33} or (
        op == 0x0F and data[i] in {0xB6, 0xB7, 0xBE, 0xBF}
    ):
        modrm_at = i + 1 if op == 0x0F else i
        if modrm_at >= len(data):
            return None
        modrm = data[modrm_at]
        mod = modrm >> 6
        rm = modrm & 7
        if not address16 and mod == 0 and rm == 5:
            disp_at = modrm_at + 1
            return _signed_disp(data, disp_at, 4)
    return None


def _classify_mem_access(data: bytes, decoded: DecodedInstruction) -> str | None:
    if decoded.is_call or decoded.is_jump or decoded.is_ret:
        return "execute"
    if not data:
        return None
    i, _operand16, _address16, _rex_w = _skip_prefixes(data)
    if i >= len(data):
        return None
    op = data[i]
    write_ops = {
        0x88, 0x89, 0xC6, 0xC7, 0x00, 0x01, 0x08, 0x09, 0x10, 0x11,
        0x20, 0x21, 0x28, 0x29, 0x30, 0x31, 0xA2, 0xA3,
    }
    read_ops = {
        0x8A, 0x8B, 0x8D, 0x02, 0x03, 0x0A, 0x0B, 0x12, 0x13,
        0x22, 0x23, 0x2A, 0x2B, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B,
        0x84, 0x85, 0xA0, 0xA1,
    }
    if op in write_ops:
        return "write"
    if op in read_ops:
        return "read"
    if op in {0x80, 0x81, 0x82, 0x83, 0xF6, 0xF7, 0xFE, 0xFF} and i + 1 < len(data):
        reg = (data[i + 1] >> 3) & 7
        if op in {0xF6, 0xF7} and reg in {0, 1}:
            return "read"
        if op == 0xFF and reg in {0, 1, 6}:
            return "write"
        return "readwrite"
    return None


def instruction_length(data: bytes) -> int:
    return decode_x64(data).length


def is_call(data: bytes) -> bool:
    return decode_x64(data).is_call
