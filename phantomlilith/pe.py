from __future__ import annotations

from dataclasses import dataclass

from phantomlilith.errors import DebuggerError
from phantomlilith.structs.pe import (
    IMAGE_BASE_RELOCATION,
    IMAGE_DIRECTORY_ENTRY_BASERELOC,
    IMAGE_DIRECTORY_ENTRY_EXPORT,
    IMAGE_DIRECTORY_ENTRY_IMPORT,
    IMAGE_DIRECTORY_ENTRY_TLS,
    IMAGE_DOS_HEADER,
    IMAGE_DOS_SIGNATURE,
    IMAGE_EXPORT_DIRECTORY,
    IMAGE_IMPORT_DESCRIPTOR,
    IMAGE_NT_HEADERS32,
    IMAGE_NT_HEADERS64,
    IMAGE_NT_OPTIONAL_HDR32_MAGIC,
    IMAGE_NT_OPTIONAL_HDR64_MAGIC,
    IMAGE_NT_SIGNATURE,
    IMAGE_ORDINAL_FLAG32,
    IMAGE_ORDINAL_FLAG64,
    IMAGE_SECTION_HEADER,
    IMAGE_TLS_DIRECTORY32,
    IMAGE_TLS_DIRECTORY64,
)


@dataclass
class PeSection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    characteristics: int


@dataclass
class PeExport:
    name: str | None
    ordinal: int
    rva: int
    address: int
    forwarder: str | None = None


@dataclass
class PeImport:
    dll: str
    name: str | None
    ordinal: int | None
    thunk_rva: int
    address: int


@dataclass
class PeRelocation:
    rva: int
    type: int


@dataclass
class PeTls:
    start: int
    end: int
    index: int
    callbacks: int


@dataclass
class _ExportTables:
    rva: int
    size: int
    names: int
    functions: int
    ordinal_base: int
    functions_rva: int
    names_rva: int
    ordinals_rva: int
    function_rvas: list[int]
    name_rvas: list[int]
    ordinals: list[int]
    names_blob: bytes
    names_blob_rva: int


class PeImage:
    def __init__(self, memory, base: int) -> None:
        self.memory = memory
        self.base = int(base)
        self.dos = IMAGE_DOS_HEADER.from_bytes(memory.read(self.base, IMAGE_DOS_HEADER.sizeof()))
        if self.dos.e_magic != IMAGE_DOS_SIGNATURE:
            raise DebuggerError(f"invalid DOS signature at 0x{self.base:X}")
        nt_address = self.base + int(self.dos.e_lfanew)
        magic_bytes = memory.read(nt_address + 24, 2)
        magic = int.from_bytes(magic_bytes, "little")
        if magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC:
            self.pe32 = False
            self.nt = IMAGE_NT_HEADERS64.from_bytes(
                memory.read(nt_address, IMAGE_NT_HEADERS64.sizeof())
            )
        elif magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC:
            self.pe32 = True
            self.nt = IMAGE_NT_HEADERS32.from_bytes(
                memory.read(nt_address, IMAGE_NT_HEADERS32.sizeof())
            )
        else:
            raise DebuggerError(f"unsupported PE magic 0x{magic:X}")
        if self.nt.Signature != IMAGE_NT_SIGNATURE:
            raise DebuggerError(f"invalid NT signature at 0x{self.base:X}")
        self.entry_rva = int(self.nt.OptionalHeader.AddressOfEntryPoint)
        self.image_size = int(self.nt.OptionalHeader.SizeOfImage)
        self.sections = self._read_sections(nt_address)
        self._export_tables: _ExportTables | None = None
        self._exports: list[PeExport] | None = None
        self._export_map: dict[str, PeExport] | None = None
        self._imports: list[PeImport] | None = None
        self._relocs: list[PeRelocation] | None = None
        self._tls: PeTls | None = None
        self._name_cache: dict[int, str] = {}

    @property
    def entry_point(self) -> int:
        return self.base + self.entry_rva

    def _read_sections(self, nt_address: int) -> list[PeSection]:
        count = int(self.nt.FileHeader.NumberOfSections)
        table = nt_address + 4 + 20 + int(self.nt.FileHeader.SizeOfOptionalHeader)
        header_size = IMAGE_SECTION_HEADER.sizeof()
        raw = self.memory.read(table, count * header_size) if count else b""
        sections = []
        for index in range(count):
            chunk = raw[index * header_size : (index + 1) * header_size]
            if len(chunk) < header_size:
                chunk = self.memory.read(table + index * header_size, header_size)
            header = IMAGE_SECTION_HEADER.from_bytes(chunk)
            sections.append(
                PeSection(
                    name=header.name,
                    virtual_address=int(header.VirtualAddress),
                    virtual_size=int(header.VirtualSize),
                    raw_size=int(header.SizeOfRawData),
                    characteristics=int(header.Characteristics),
                )
            )
        return sections

    def _load_export_tables(self) -> _ExportTables | None:
        if self._export_tables is not None:
            return self._export_tables
        directory = self.nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
        rva = int(directory.VirtualAddress)
        size = int(directory.Size)
        if not rva or not size:
            return None
        export_dir = IMAGE_EXPORT_DIRECTORY.from_bytes(
            self.memory.read(self.base + rva, IMAGE_EXPORT_DIRECTORY.sizeof())
        )
        names = int(export_dir.NumberOfNames)
        functions = int(export_dir.NumberOfFunctions)
        functions_rva = int(export_dir.AddressOfFunctions)
        names_rva = int(export_dir.AddressOfNames)
        ordinals_rva = int(export_dir.AddressOfNameOrdinals)

        function_rvas: list[int] = []
        if functions:
            raw = self.memory.read(self.base + functions_rva, functions * 4)
            function_rvas = [
                int.from_bytes(raw[i : i + 4], "little") for i in range(0, len(raw), 4)
            ]

        name_rvas: list[int] = []
        ordinals: list[int] = []
        names_blob = b""
        names_blob_rva = 0
        if names:
            name_rvas_raw = self.memory.read(self.base + names_rva, names * 4)
            ordinals_raw = self.memory.read(self.base + ordinals_rva, names * 2)
            name_rvas = [
                int.from_bytes(name_rvas_raw[i * 4 : i * 4 + 4], "little")
                for i in range(names)
            ]
            ordinals = [
                int.from_bytes(ordinals_raw[i * 2 : i * 2 + 2], "little")
                for i in range(names)
            ]
            min_rva = min(name_rvas)
            max_rva = max(name_rvas)
            span = max_rva - min_rva + 512
            if 0 < span <= 2 * 1024 * 1024:
                names_blob = self.memory.read(self.base + min_rva, span)
                names_blob_rva = min_rva

        self._export_tables = _ExportTables(
            rva=rva,
            size=size,
            names=names,
            functions=functions,
            ordinal_base=int(export_dir.Base),
            functions_rva=functions_rva,
            names_rva=names_rva,
            ordinals_rva=ordinals_rva,
            function_rvas=function_rvas,
            name_rvas=name_rvas,
            ordinals=ordinals,
            names_blob=names_blob,
            names_blob_rva=names_blob_rva,
        )
        return self._export_tables

    def _name_at(self, tables: _ExportTables, index: int) -> str:
        cached = self._name_cache.get(index)
        if cached is not None:
            return cached
        name_rva = tables.name_rvas[index]
        if tables.names_blob:
            offset = name_rva - tables.names_blob_rva
            if 0 <= offset < len(tables.names_blob):
                text = tables.names_blob[offset:].split(b"\x00", 1)[0].decode(
                    "ascii", errors="replace"
                )
                self._name_cache[index] = text
                return text
        text = self._read_ascii(self.base + name_rva)
        self._name_cache[index] = text
        return text

    def _binary_search_name(self, tables: _ExportTables, target: str) -> int | None:
        lo = 0
        hi = tables.names - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            current = self._name_at(tables, mid)
            if current == target:
                return mid
            if current < target:
                lo = mid + 1
            else:
                hi = mid - 1
        return None

    def _export_from_name_index(self, tables: _ExportTables, name_index: int) -> PeExport:
        ordinal_index = tables.ordinals[name_index]
        func_rva = tables.function_rvas[ordinal_index] if ordinal_index < len(tables.function_rvas) else 0
        name = self._name_at(tables, name_index)
        return self._make_export(tables, ordinal_index, func_rva, name)

    def _make_export(
        self,
        tables: _ExportTables,
        index: int,
        func_rva: int,
        name: str | None,
    ) -> PeExport:
        forwarder = None
        address = self.base + func_rva
        if tables.rva <= func_rva < tables.rva + tables.size:
            forwarder = self._read_ascii(address)
            address = 0
        return PeExport(
            name=name,
            ordinal=tables.ordinal_base + index,
            rva=func_rva,
            address=address,
            forwarder=forwarder,
        )

    def exports(self) -> list[PeExport]:
        if self._exports is not None:
            return self._exports
        tables = self._load_export_tables()
        if tables is None:
            self._exports = []
            self._export_map = {}
            return self._exports
        name_map: dict[int, str] = {}
        for i in range(tables.names):
            name_map[tables.ordinals[i]] = self._name_at(tables, i)
        results: list[PeExport] = []
        export_map: dict[str, PeExport] = {}
        for index, func_rva in enumerate(tables.function_rvas):
            if not func_rva:
                continue
            item = self._make_export(tables, index, func_rva, name_map.get(index))
            results.append(item)
            if item.name:
                export_map[item.name.lower()] = item
        self._exports = results
        self._export_map = export_map
        return results

    def export(self, name: str) -> int:
        tables = self._load_export_tables()
        if tables is None:
            raise DebuggerError(f"export not found: {name}")
        if self._export_map is not None:
            item = self._export_map.get(name.lower())
            if item is None:
                raise DebuggerError(f"export not found: {name}")
            if item.forwarder:
                raise DebuggerError(f"export {name} is forwarded to {item.forwarder}")
            return item.address

        index = self._binary_search_name(tables, name)
        item = None
        if index is not None:
            item = self._export_from_name_index(tables, index)
        else:
            target = name.lower()
            for i in range(tables.names):
                current = self._name_at(tables, i)
                if current.lower() == target:
                    item = self._export_from_name_index(tables, i)
                    break
        if item is None:
            raise DebuggerError(f"export not found: {name}")
        if item.forwarder:
            raise DebuggerError(f"export {name} is forwarded to {item.forwarder}")
        return item.address

    def _directory(self, index: int) -> tuple[int, int]:
        directory = self.nt.OptionalHeader.DataDirectory[index]
        return int(directory.VirtualAddress), int(directory.Size)

    def imports(self) -> list[PeImport]:
        if self._imports is not None:
            return self._imports
        rva, size = self._directory(IMAGE_DIRECTORY_ENTRY_IMPORT)
        results: list[PeImport] = []
        if not rva or not size:
            self._imports = results
            return results
        thunk_size = 4 if self.pe32 else 8
        ordinal_flag = IMAGE_ORDINAL_FLAG32 if self.pe32 else IMAGE_ORDINAL_FLAG64
        offset = 0
        desc_size = IMAGE_IMPORT_DESCRIPTOR.sizeof()
        while offset + desc_size <= size:
            desc = IMAGE_IMPORT_DESCRIPTOR.from_bytes(
                self.memory.read(self.base + rva + offset, desc_size)
            )
            if not desc.Name and not desc.FirstThunk:
                break
            dll = self._read_ascii(self.base + int(desc.Name)) if desc.Name else ""
            thunk_rva = int(desc.OriginalFirstThunk or desc.FirstThunk)
            iat_rva = int(desc.FirstThunk)
            index = 0
            while thunk_rva:
                raw = self.memory.read(self.base + thunk_rva + index * thunk_size, thunk_size)
                value = int.from_bytes(raw, "little")
                if not value:
                    break
                name = None
                ordinal = None
                if value & ordinal_flag:
                    ordinal = value & 0xFFFF
                else:
                    name = self._read_ascii(self.base + (value & 0x7FFFFFFF) + 2)
                results.append(
                    PeImport(
                        dll=dll,
                        name=name,
                        ordinal=ordinal,
                        thunk_rva=iat_rva + index * thunk_size,
                        address=self.base + iat_rva + index * thunk_size,
                    )
                )
                index += 1
                if index > 4096:
                    break
            offset += desc_size
        self._imports = results
        return results

    def relocations(self) -> list[PeRelocation]:
        if self._relocs is not None:
            return self._relocs
        rva, size = self._directory(IMAGE_DIRECTORY_ENTRY_BASERELOC)
        results: list[PeRelocation] = []
        if not rva or not size:
            self._relocs = results
            return results
        offset = 0
        header_size = IMAGE_BASE_RELOCATION.sizeof()
        while offset + header_size <= size:
            block = IMAGE_BASE_RELOCATION.from_bytes(
                self.memory.read(self.base + rva + offset, header_size)
            )
            block_size = int(block.SizeOfBlock)
            if block_size < header_size:
                break
            count = (block_size - header_size) // 2
            raw = self.memory.read(self.base + rva + offset + header_size, count * 2)
            for i in range(count):
                entry = int.from_bytes(raw[i * 2 : i * 2 + 2], "little")
                rel_type = entry >> 12
                rel_off = entry & 0x0FFF
                if rel_type:
                    results.append(PeRelocation(rva=int(block.VirtualAddress) + rel_off, type=rel_type))
            offset += block_size
        self._relocs = results
        return results

    def tls(self) -> PeTls | None:
        if self._tls is not None:
            return self._tls
        rva, size = self._directory(IMAGE_DIRECTORY_ENTRY_TLS)
        if not rva or not size:
            return None
        if self.pe32:
            raw = IMAGE_TLS_DIRECTORY32.from_bytes(
                self.memory.read(self.base + rva, IMAGE_TLS_DIRECTORY32.sizeof())
            )
        else:
            raw = IMAGE_TLS_DIRECTORY64.from_bytes(
                self.memory.read(self.base + rva, IMAGE_TLS_DIRECTORY64.sizeof())
            )
        self._tls = PeTls(
            start=int(raw.StartAddressOfRawData),
            end=int(raw.EndAddressOfRawData),
            index=int(raw.AddressOfIndex),
            callbacks=int(raw.AddressOfCallBacks),
        )
        return self._tls

    def _read_ascii(self, address: int, limit: int = 512) -> str:
        chunk = 64
        data = b""
        while len(data) < limit:
            take = min(chunk, limit - len(data))
            piece = self.memory.read(address + len(data), take)
            data += piece
            if b"\x00" in piece or len(piece) < take:
                break
            chunk *= 2
        return data.split(b"\x00", 1)[0].decode("ascii", errors="replace")
