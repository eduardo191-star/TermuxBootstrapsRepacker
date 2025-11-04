#!/usr/bin/env python3
"""
elf_so_ce.py – FINAL v5.0
- Auto-detects & extracts ALL embedded ZIPs to CWD
- No /extracted folder
- Clean menu: 7=Repack, 8=Convert, 9=Exit
- Improved code quality with dataclasses, logging, and argparse
"""

import sys
import struct
import binascii
import argparse
import logging
from pathlib import Path
from dataclasses import dataclass
from typing import List, Optional, Tuple

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# ELF constants
# --------------------------------------------------------------------------- #
EI_MAG0, EI_MAG1, EI_MAG2, EI_MAG3 = 0, 1, 2, 3
EI_CLASS, EI_DATA, EI_VERSION, EI_OSABI = 4, 5, 6, 7
EI_ABIVERSION, EI_PAD = 8, 9

ELFCLASSNONE, ELFCLASS32, ELFCLASS64 = 0, 1, 2
ELFDATANONE, ELFDATA2LSB, ELFDATA2MSB = 0, 1, 2

ET_NONE, ET_REL, ET_EXEC, ET_DYN, ET_CORE = 0, 1, 2, 3, 4

EM_NONE, EM_386, EM_ARM, EM_X86_64, EM_AARCH64 = 0, 3, 40, 62, 183
MACHINE_NAMES = {
    EM_386: "x86", EM_X86_64: "x86-64", EM_ARM: "ARM", EM_AARCH64: "AArch64"
}

PT_NULL, PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE = 0, 1, 2, 3, 4
PT_PHDR, PT_TLS, PT_GNU_STACK = 6, 7, 0x6474e551
PT_NAMES = {
    PT_NULL: "NULL", PT_LOAD: "LOAD", PT_DYNAMIC: "DYNAMIC",
    PT_INTERP: "INTERP", PT_NOTE: "NOTE", PT_PHDR: "PHDR",
    PT_TLS: "TLS", PT_GNU_STACK: "GNU_STACK"
}

SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB = 0, 1, 2, 3
SHT_RELA, SHT_HASH, SHT_DYNAMIC, SHT_NOBITS, SHT_REL, SHT_DYNSYM = 4, 5, 6, 8, 9, 11
SHT_NAMES = {
    SHT_NULL: "NULL", SHT_PROGBITS: "PROGBITS", SHT_SYMTAB: "SYMTAB",
    SHT_STRTAB: "STRTAB", SHT_RELA: "RELA", SHT_HASH: "HASH",
    SHT_DYNAMIC: "DYNAMIC", SHT_NOBITS: "NOBITS", SHT_REL: "REL",
    SHT_DYNSYM: "DYNSYM"
}

SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4

# ZIP-related constants
ZIP_SIGNATURE = b'PK'
ZIP_LOCAL_FILE_HEADER = b'PK\x03\x04'
ZIP_EOCD_SIGNATURE = b'PK\x05\x06'
EOCD_MIN_SIZE = 22
LARGE_ZIP_THRESHOLD = 1024 * 1024  # 1 MB

DT_NULL, DT_NEEDED, DT_PLTRELSZ, DT_PLTGOT, DT_HASH = 0, 1, 2, 3, 4
DT_STRTAB, DT_SYMTAB, DT_RELA, DT_RELASZ, DT_RELAENT = 5, 6, 7, 8, 9
DT_STRSZ, DT_SYMENT, DT_JMPREL, DT_PLTREL = 10, 11, 23, 20
DT_SONAME, DT_RUNPATH, DT_RPATH = 14, 29, 15
DT_NAMES = {
    DT_NULL: "NULL", DT_NEEDED: "NEEDED", DT_PLTRELSZ: "PLTRELSZ",
    DT_STRTAB: "STRTAB", DT_SYMTAB: "SYMTAB", DT_RELA: "RELA",
    DT_JMPREL: "JMPREL", DT_PLTREL: "PLTREL", DT_SONAME: "SONAME",
    DT_RUNPATH: "RUNPATH", DT_RPATH: "RPATH"
}

# --------------------------------------------------------------------------- #
# Structures
# --------------------------------------------------------------------------- #
@dataclass
class ElfHeader:
    """ELF file header structure."""
    e_type: int
    e_machine: int
    e_version: int
    e_entry: int
    e_phoff: int
    e_shoff: int
    e_flags: int
    e_ehsize: int
    e_phentsize: int
    e_phnum: int
    e_shentsize: int
    e_shnum: int
    e_shstrndx: int

@dataclass
class ProgramHeader:
    """ELF program header structure."""
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_align: int

@dataclass
class SectionHeader:
    """ELF section header structure."""
    sh_name: int
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int

@dataclass
class DynamicEntry:
    """ELF dynamic section entry."""
    d_tag: int
    d_val: int

@dataclass
class Symbol:
    """ELF symbol table entry."""
    st_name: int
    st_value: int
    st_size: int
    st_info: int
    st_other: int
    st_shndx: int

@dataclass
class Relocation:
    """ELF relocation entry."""
    r_offset: int
    r_info: int
    r_addend: int


# --------------------------------------------------------------------------- #
# ELF class
# --------------------------------------------------------------------------- #
class ELF:
    """
    Parser and editor for ELF (Executable and Linkable Format) files.

    This class provides functionality to parse, analyze, and modify ELF binaries
    including shared libraries (.so files).
    """

    def __init__(self, data: bytes):
        """
        Initialize ELF parser with binary data.

        Args:
            data: Raw bytes of the ELF file

        Raises:
            ValueError: If the file is not a valid ELF file
        """
        self.data = bytearray(data)
        self.is64 = False
        self.is_be = False
        self.endian = '<'

        self.hdr = self._parse_header()
        self.phdrs = self._parse_phdrs()
        self.shdrs = self._parse_shdrs()

        self.shstrtab = self._load_shstrtab()
        self.dynamic = self._load_dynamic()
        self.dynstr = self._load_dynstr()
        self.strtab = self._load_strtab()

        self.dynsym = self._load_dynsym()
        self.symtab = self._load_symtab()
        self.rela_dyn = self._load_rela_dyn()
        self.rela_plt = self._load_rela_plt()

    def _parse_header(self) -> ElfHeader:
        if len(self.data) < 64:
            if self.data[:2] == b'PK':
                raise ValueError("This is a ZIP file! Use 'unzip' first.")
            raise ValueError("File too small to be ELF")
        if self.data[:4] != b'\x7fELF':
            if self.data[:2] == b'PK':
                raise ValueError("This is a ZIP file! Use 'unzip' first.")
            raise ValueError("Not an ELF file (bad magic)")

        e_ident = self.data[:16]
        e_class = e_ident[EI_CLASS]
        e_data  = e_ident[EI_DATA]

        if e_class not in (ELFCLASS32, ELFCLASS64):
            raise ValueError(f"Unsupported ELF class {e_class}")
        if e_data not in (ELFDATA2LSB, ELFDATA2MSB):
            raise ValueError(f"Unsupported ELF data encoding {e_data}")

        self.is64 = (e_class == ELFCLASS64)
        self.is_be = (e_data == ELFDATA2MSB)
        self.endian = '>' if self.is_be else '<'

        fmt64 = self.endian + 'HHIQQQIHHHHHH'
        fmt32 = self.endian + 'HHIIIIIHHHHHH'

        offset = 16
        if self.is64:
            unpacked = struct.unpack_from(fmt64, self.data, offset)
        else:
            unpacked = struct.unpack_from(fmt32, self.data, offset)

        return ElfHeader(*unpacked)

    def _parse_phdrs(self) -> List[ProgramHeader]:
        phdrs = []
        if not self.hdr.e_phoff or not self.hdr.e_phnum:
            return phdrs

        for i in range(self.hdr.e_phnum):
            off = self.hdr.e_phoff + i * self.hdr.e_phentsize
            if self.is64:
                fmt = self.endian + 'IIQQQQQQ'
                unpacked = struct.unpack_from(fmt, self.data, off)
                phdrs.append(ProgramHeader(*unpacked))
            else:
                fmt = self.endian + 'IIIIIIII'
                unpacked = struct.unpack_from(fmt, self.data, off)
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = unpacked
                phdrs.append(ProgramHeader(p_type, p_flags, p_offset, p_vaddr,
                                          p_paddr, p_filesz, p_memsz, p_align))
        return phdrs

    def _parse_shdrs(self) -> List[SectionHeader]:
        shdrs = []
        if not self.hdr.e_shoff or not self.hdr.e_shnum:
            return shdrs

        for i in range(self.hdr.e_shnum):
            off = self.hdr.e_shoff + i * self.hdr.e_shentsize
            if self.is64:
                fmt = self.endian + 'IIQQQQIIQQ'
            else:
                fmt = self.endian + 'IIIIIIIIII'
            unpacked = struct.unpack_from(fmt, self.data, off)
            shdrs.append(SectionHeader(*unpacked))
        return shdrs

    def _load_shstrtab(self) -> bytes:
        idx = self.hdr.e_shstrndx
        if idx >= len(self.shdrs) or idx == 0:
            return b''
        sh = self.shdrs[idx]
        return self.data[sh.sh_offset:sh.sh_offset + sh.sh_size]

    def _load_dynstr(self) -> bytes:
        vaddr = size = None
        for d in self.dynamic:
            if d.d_tag == DT_STRTAB: vaddr = d.d_val
            elif d.d_tag == DT_STRSZ: size = d.d_val
        if vaddr is None or size is None: return b''
        off = self._vaddr_to_offset(vaddr)
        return self.data[off:off + size] if off is not None else b''

    def _load_strtab(self) -> bytes:
        for i, sh in enumerate(self.shdrs):
            if self.get_section_name(i) == '.strtab':
                return self.data[sh.sh_offset:sh.sh_offset + sh.sh_size]
        return b''

    def get_section_name(self, idx: int) -> str:
        if idx >= len(self.shdrs): return ''
        off = self.shdrs[idx].sh_name
        return self._get_string(self.shstrtab, off)

    def _get_string(self, table: bytes, offset: int) -> str:
        if offset >= len(table): return ''
        end = table.find(b'\x00', offset)
        return table[offset:end].decode('utf-8', errors='ignore') if end != -1 else ''

    def _load_dynamic(self) -> List[DynamicEntry]:
        for ph in self.phdrs:
            if ph.p_type == PT_DYNAMIC:
                return list(self._parse_dynamic(self.data[ph.p_offset:ph.p_offset + ph.p_filesz]))
        for sh in self.shdrs:
            if self.get_section_name(self.shdrs.index(sh)) == '.dynamic':
                return list(self._parse_dynamic(self.data[sh.sh_offset:sh.sh_offset + sh.sh_size]))
        return []

    def _parse_dynamic(self, data: bytes):
        ptr = 8 if self.is64 else 4
        fmt = self.endian + ('QQ' if self.is64 else 'II')
        i = 0
        while i + ptr*2 <= len(data):
            d_tag, d_val = struct.unpack_from(fmt, data, i)
            yield DynamicEntry(d_tag, d_val)
            if d_tag == DT_NULL: break
            i += ptr * 2

    def _load_dynsym(self) -> List[Symbol]:
        vaddr = entsize = None
        for d in self.dynamic:
            if d.d_tag == DT_SYMTAB: vaddr = d.d_val
            elif d.d_tag == DT_SYMENT: entsize = d.d_val
        if not vaddr or not entsize: return []
        off = self._vaddr_to_offset(vaddr)
        if off is None: return []
        limit = len(self.data)
        for ph in self.phdrs:
            if ph.p_type == PT_LOAD and ph.p_vaddr <= vaddr < ph.p_vaddr + ph.p_filesz:
                limit = ph.p_offset + ph.p_filesz
                break
        size = limit - off
        return self._parse_symtab(off, size, entsize)

    def _load_symtab(self) -> List[Symbol]:
        for sh in self.shdrs:
            if sh.sh_type == SHT_SYMTAB:
                entsize = sh.sh_entsize or (24 if self.is64 else 16)
                return self._parse_symtab(sh.sh_offset, sh.sh_size, entsize)
        return []

    def _parse_symtab(self, offset: int, size: int, entsize: int) -> List[Symbol]:
        syms = []
        i = offset
        while i + entsize <= offset + size:
            raw = self.data[i:i + entsize]
            sym = self._parse_symbol(raw)
            if sym.st_name == 0 and sym.st_value == 0 and sym.st_size == 0:
                break
            syms.append(sym)
            i += entsize
        return syms

    def _parse_symbol(self, raw: bytes) -> Symbol:
        if self.is64:
            fmt = self.endian + 'IBBHQQ'
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(fmt, raw)
        else:
            fmt = self.endian + 'IIIBBH'
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(fmt, raw)
        return Symbol(st_name, st_value, st_size, st_info, st_other, st_shndx)

    def _load_rela_dyn(self) -> List[Relocation]:
        vaddr = size = entsize = None
        for d in self.dynamic:
            if d.d_tag == DT_RELA: vaddr = d.d_val
            elif d.d_tag == DT_RELASZ: size = d.d_val
            elif d.d_tag == DT_RELAENT: entsize = d.d_val
        if not vaddr or not size: return []
        off = self._vaddr_to_offset(vaddr)
        if off is None: return []
        entsize = entsize or (24 if self.is64 else 12)
        return self._parse_rela(off, size, entsize)

    def _load_rela_plt(self) -> List[Relocation]:
        vaddr = size = None
        for d in self.dynamic:
            if d.d_tag == DT_JMPREL: vaddr = d.d_val
            elif d.d_tag == DT_PLTRELSZ: size = d.d_val
        if not vaddr or not size: return []
        off = self._vaddr_to_offset(vaddr)
        if off is None: return []
        is_rela = any(d.d_tag == DT_PLTREL and d.d_val == 7 for d in self.dynamic)
        entsize = 24 if (self.is64 or is_rela) else 12
        return self._parse_rela(off, size, entsize)

    def _parse_rela(self, offset: int, size: int, entsize: int) -> List[Relocation]:
        rels = []
        i = offset
        while i + entsize <= offset + size:
            if self.is64:
                r_offset, r_info, r_addend = struct.unpack_from(self.endian + 'QQq', self.data, i)
            else:
                r_offset, r_info, r_addend = struct.unpack_from(self.endian + 'IIi', self.data, i)
            rels.append(Relocation(r_offset, r_info, r_addend))
            i += entsize
        return rels

    def _vaddr_to_offset(self, vaddr: int) -> Optional[int]:
        for ph in self.phdrs:
            if ph.p_type == PT_LOAD and ph.p_vaddr <= vaddr < ph.p_vaddr + ph.p_filesz:
                return ph.p_offset + (vaddr - ph.p_vaddr)
        return None

    def save_elf(self, output_path: str) -> None:
        """
        Save the modified ELF data to a file.

        Args:
            output_path: Path where the ELF file should be saved
        """
        out_path = Path(output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, 'wb') as f:
            f.write(self.data)
        logger.info(f"Saved ELF to {output_path}")

    def hexdump(self, offset: int, length: int = 256, width: int = 16) -> str:
        """
        Generate a hexdump of the ELF data at the specified offset.

        Args:
            offset: Starting offset in the file
            length: Number of bytes to dump (default: 256)
            width: Number of bytes per line (default: 16)

        Returns:
            Formatted hexdump string
        """
        data = self.data[offset:offset + length]
        lines = []
        for i in range(0, len(data), width):
            chunk = data[i:i + width]
            hexp = ' '.join(f'{b:02x}' for b in chunk)
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            lines.append(f"{offset + i:08x}: {hexp.ljust(width * 3)}  {asc}")
        return '\n'.join(lines)

    # === AUTO ZIP DETECTION ===
    def find_all_embedded_zips(self) -> List[Tuple[int, int]]:
        """
        Scan the ELF binary for embedded ZIP archives.

        Returns:
            List of tuples containing (offset, size) for each ZIP found
        """
        data = self.data
        size = len(data)
        zips = []
        pos = 0

        while True:
            pos = data.find(ZIP_SIGNATURE, pos)
            if pos == -1:
                break

            if pos + 4 <= size:
                magic = data[pos:pos+4]
                if magic in (ZIP_LOCAL_FILE_HEADER, ZIP_EOCD_SIGNATURE):
                    eocd = data.find(ZIP_EOCD_SIGNATURE, pos)
                    if eocd != -1 and eocd + EOCD_MIN_SIZE <= size:
                        disk_num = struct.unpack_from('<H', data, eocd + 4)[0]
                        cd_disk = struct.unpack_from('<H', data, eocd + 6)[0]
                        if disk_num == cd_disk == 0:
                            cd_size = struct.unpack_from('<I', data, eocd + 12)[0]
                            cd_offset = struct.unpack_from('<I', data, eocd + 16)[0]
                            zip_end = eocd + EOCD_MIN_SIZE
                            if cd_offset >= pos:
                                zip_len = zip_end - pos
                                zips.append((pos, zip_len))
                                pos = zip_end
                                continue

                    # Fallback: ZIP to EOF
                    zip_len = size - pos
                    if zip_len > LARGE_ZIP_THRESHOLD:
                        zips.append((pos, zip_len))
                        pos = size
                else:
                    # Skip ahead more intelligently after invalid PK signature
                    pos += 2
                    continue
            pos += 1

        return zips

    def repack_bootstrap_zip(self, new_zip_path: str) -> int:
        """
        Replace the first embedded ZIP with a new ZIP file.

        Args:
            new_zip_path: Path to the new ZIP file to embed

        Returns:
            Size delta (positive if new ZIP is larger, negative if smaller)

        Raises:
            ValueError: If no ZIP is found or new file is not a valid ZIP
        """
        zips = self.find_all_embedded_zips()
        if not zips:
            raise ValueError("No embedded ZIP found in the ELF file to repack")
        start, old_len = zips[0]  # Only repack first ZIP
        with open(new_zip_path, 'rb') as f:
            new_zip = f.read()

        if len(new_zip) < 2 or new_zip[:2] != b'PK':
            raise ValueError("New file is not a valid ZIP")

        delta = len(new_zip) - old_len
        # Replace old ZIP with new ZIP (works for any size difference)
        self.data[start:start + old_len] = new_zip

        return delta


# --------------------------------------------------------------------------- #
# Patching helpers
# --------------------------------------------------------------------------- #
def patch_bytes(buf: bytearray, offset: int, newbytes) -> None:
    """
    Patch bytes in a buffer at the specified offset.

    Args:
        buf: The buffer to modify
        offset: Offset where to write the new bytes
        newbytes: Bytes to write (can be hex string or bytes)

    Raises:
        ValueError: If offset is invalid or bytes don't fit
    """
    if isinstance(newbytes, str):
        newbytes = binascii.unhexlify(newbytes.replace(' ', ''))

    if offset < 0:
        raise ValueError(f"Invalid offset: {offset} (must be non-negative)")
    if offset + len(newbytes) > len(buf):
        raise ValueError(
            f"Cannot write {len(newbytes)} bytes at offset {offset}: "
            f"would exceed buffer size {len(buf)}"
        )

    buf[offset:offset + len(newbytes)] = newbytes

def _get_table_offset(elf: ELF, table: bytes) -> int:
    idx = elf.data.find(table)
    if idx == -1:
        raise ValueError("String table not found in file")
    return idx

def patch_string(buf: bytearray, elf: ELF, old: str, new: str) -> str:
    """
    Patch a string in the ELF string tables.

    Args:
        buf: Buffer to modify
        elf: ELF object
        old: Old string to find
        new: New string to replace with

    Returns:
        Success message indicating which table was patched

    Raises:
        ValueError: If new string is longer than old or string not found
    """
    oldb, newb = old.encode('utf-8'), new.encode('utf-8')
    if len(newb) > len(oldb):
        raise ValueError(
            f"New string '{new}' ({len(newb)} bytes) is longer than "
            f"old string '{old}' ({len(oldb)} bytes)"
        )
    pad = b'\x00' * (len(oldb) - len(newb))

    for table, name in [(elf.dynstr, '.dynstr'), (elf.strtab, '.strtab')]:
        if not table:
            continue
        pos = table.find(oldb)
        if pos != -1:
            base = _get_table_offset(elf, table)
            patch_bytes(buf, base + pos, newb + pad)
            return f"Patched '{old}' -> '{new}' in {name}"
    raise ValueError(f"String '{old}' not found in .dynstr or .strtab")

def patch_symbol_name(buf: bytearray, elf: ELF, old_name: str, new_name: str) -> str:
    """
    Rename a dynamic symbol in the ELF file.

    Args:
        buf: Buffer to modify
        elf: ELF object
        old_name: Old symbol name
        new_name: New symbol name

    Returns:
        Success message

    Raises:
        ValueError: If new name is longer than old or symbol not found
    """
    oldb, newb = old_name.encode('utf-8'), new_name.encode('utf-8')
    if len(newb) > len(oldb):
        raise ValueError(
            f"New symbol name '{new_name}' ({len(newb)} bytes) is longer than "
            f"old name '{old_name}' ({len(oldb)} bytes)"
        )
    pad = b'\x00' * (len(oldb) - len(newb))

    for sym in elf.dynsym:
        name = elf._get_string(elf.dynstr, sym.st_name)
        if name == old_name:
            base = _get_table_offset(elf, elf.dynstr)
            patch_bytes(buf, base + sym.st_name, newb + pad)
            return f"Symbol renamed '{old_name}' -> '{new_name}' in .dynsym"
    raise ValueError(f"Symbol '{old_name}' not found in .dynsym")


# --------------------------------------------------------------------------- #
# 32 to 64 conversion
# --------------------------------------------------------------------------- #
def convert_32_to_64(elf32: ELF) -> bytearray:
    """
    Convert a 32-bit ELF file to 64-bit (experimental).

    Args:
        elf32: 32-bit ELF object

    Returns:
        Converted 64-bit ELF data

    Raises:
        ValueError: If the input is already 64-bit
    """
    if elf32.is64:
        raise ValueError("Already 64-bit")

    e_ident = bytearray(16)
    e_ident[:4] = b'\x7fELF'
    e_ident[EI_CLASS] = ELFCLASS64
    e_ident[EI_DATA:EI_ABIVERSION+1] = elf32.data[EI_DATA:EI_ABIVERSION+1]

    machine = EM_AARCH64 if elf32.hdr.e_machine == EM_ARM else EM_X86_64

    hdr = struct.pack(
        elf32.endian + 'HHIQQQIHHHHHH',
        elf32.hdr.e_type, machine, 1, elf32.hdr.e_entry,
        64, 0, elf32.hdr.e_flags, 64, 56, elf32.hdr.e_phnum,
        64, elf32.hdr.e_shnum, elf32.hdr.e_shstrndx
    )

    phdrs = bytearray()
    for ph in elf32.phdrs:
        phdr = struct.pack(elf32.endian + 'IIQQQQQQ',
                           ph.p_type, ph.p_flags, ph.p_offset, ph.p_vaddr,
                           ph.p_paddr, ph.p_filesz, ph.p_memsz, ph.p_align)
        phdrs += phdr

    result = bytearray(hdr + phdrs)
    data_start = (len(result) + 0xfff) & ~0xfff
    result += b'\x00' * (data_start - len(result))
    result += elf32.data[data_start - len(phdrs) - len(hdr):]
    return result


# --------------------------------------------------------------------------- #
# Info printer
# --------------------------------------------------------------------------- #
def print_info(elf: ELF):
    print("=" * 80)
    print("ELF HEADER")
    print("=" * 80)
    print(f"Class       : {'64-bit' if elf.is64 else '32-bit'}")
    print(f"Data        : {'Big-endian' if elf.is_be else 'Little-endian'}")
    type_names = ['NONE', 'REL', 'EXEC', 'DYN', 'CORE']
    print(f"Type        : {elf.hdr.e_type} ({type_names[elf.hdr.e_type]})")
    print(f"Machine     : {elf.hdr.e_machine} ({MACHINE_NAMES.get(elf.hdr.e_machine, 'UNKNOWN')})")
    print(f"Entry point : 0x{elf.hdr.e_entry:x}")
    print(f"PH offset   : {elf.hdr.e_phoff} (count: {elf.hdr.e_phnum})")
    print(f"SH offset   : {elf.hdr.e_shoff} (count: {elf.hdr.e_shnum})")
    print(f"Flags       : 0x{elf.hdr.e_flags:x}")

    if elf.phdrs:
        print("\n" + "=" * 80)
        print("PROGRAM HEADERS")
        print("=" * 80)
        for i, ph in enumerate(elf.phdrs):
            ptype = PT_NAMES.get(ph.p_type, f"0x{ph.p_type:x}")
            flags = ('R' if ph.p_flags & 4 else '-') + \
                    ('W' if ph.p_flags & 2 else '-') + \
                    ('X' if ph.p_flags & 1 else '-')
            print(f"[{i:02}] {ptype:<14} {flags} off=0x{ph.p_offset:x} vaddr=0x{ph.p_vaddr:x} filesz={ph.p_filesz} memsz={ph.p_memsz}")

    if elf.shdrs:
        print("\n" + "=" * 80)
        print("SECTION HEADERS")
        print("=" * 80)
        for i, sh in enumerate(elf.shdrs):
            name = elf.get_section_name(i)
            stype = SHT_NAMES.get(sh.sh_type, f"0x{sh.sh_type:x}")
            flags = ''
            if sh.sh_flags & SHF_WRITE: flags += 'W'
            if sh.sh_flags & SHF_ALLOC: flags += 'A'
            if sh.sh_flags & SHF_EXECINSTR: flags += 'X'
            print(f"[{i:02}] {name:<20} {stype:<12} {flags:<4} addr=0x{sh.sh_addr:x} off=0x{sh.sh_offset:x} size={sh.sh_size}")

    if elf.dynamic:
        print("\n" + "=" * 80)
        print("DYNAMIC SECTION")
        print("=" * 80)
        for d in elf.dynamic[:50]:
            tag = DT_NAMES.get(d.d_tag, f"0x{d.d_tag:x}")
            if d.d_tag in (DT_NEEDED, DT_SONAME, DT_RUNPATH, DT_RPATH):
                val = elf._get_string(elf.dynstr, d.d_val)
            else:
                val = f"0x{d.d_val:x}"
            print(f"{tag:<16} {val}")

    if elf.dynsym:
        print("\n" + "=" * 80)
        print("DYNAMIC SYMBOLS (first 50)")
        print("=" * 80)
        for i, sym in enumerate(elf.dynsym[:50]):
            name = elf._get_string(elf.dynstr, sym.st_name)
            bind = (sym.st_info >> 4) & 0xf
            typ  = sym.st_info & 0xf
            print(f"[{i:3}] {name:<30} val=0x{sym.st_value:x} size={sym.st_size} {bind}/{typ}")

    if elf.rela_dyn or elf.rela_plt:
        print(f"\nRelocations: {len(elf.rela_dyn)} .rela.dyn + {len(elf.rela_plt)} .rela.plt")

    # Show embedded ZIPs
    try:
        zips = elf.find_all_embedded_zips()
        if zips:
            print(f"\nEmbedded ZIPs: {len(zips)}")
            for i, (off, sz) in enumerate(zips):
                print(f"  [{i}] offset=0x{off:x}, size={sz} bytes ({sz/1024/1024:.2f} MB)")
    except:
        pass


# --------------------------------------------------------------------------- #
# CLI command implementations
# --------------------------------------------------------------------------- #
def do_info(path: str):
    """Display ELF file information."""
    file_path = Path(path)
    with open(file_path, 'rb') as f:
        elf = ELF(f.read())
    print_info(elf)

def do_hexdump(path: str, offset: int, length: int):
    """Display hexdump of ELF file region."""
    file_path = Path(path)
    with open(file_path, 'rb') as f:
        elf = ELF(f.read())
    print(elf.hexdump(offset, length))

def do_patch(path: str, offset: int, hexstr: str, out: Optional[str] = None):
    """Patch bytes in an ELF file."""
    file_path = Path(path)
    with open(file_path, 'rb') as f:
        data = bytearray(f.read())
    elf = ELF(data)
    patch_bytes(elf.data, offset, hexstr)
    out = out or (str(path) + ".patched")
    elf.save_elf(out)
    logger.info(f"Patched bytes saved to {out}")

def do_strpatch(path: str, old: str, new: str, out: Optional[str] = None):
    """Patch a string in an ELF file."""
    file_path = Path(path)
    with open(file_path, 'rb') as f:
        data = bytearray(f.read())
    elf = ELF(data)
    msg = patch_string(elf.data, elf, old, new)
    out = out or (str(path) + ".strpatched")
    elf.save_elf(out)
    logger.info(f"{msg}, saved to {out}")

def do_sympatch(path: str, old: str, new: str, out: Optional[str] = None):
    """Patch a symbol name in an ELF file."""
    file_path = Path(path)
    with open(file_path, 'rb') as f:
        data = bytearray(f.read())
    elf = ELF(data)
    msg = patch_symbol_name(elf.data, elf, old, new)
    out = out or (str(path) + ".sympatched")
    elf.save_elf(out)
    logger.info(f"{msg}, saved to {out}")

def do_bootstrap_repack(in_so: str, new_zip: str, out_so: str):
    """Repack an embedded ZIP in an ELF file."""
    in_path = Path(in_so)
    with open(in_path, 'rb') as f:
        data = bytearray(f.read())
    elf = ELF(data)
    delta = elf.repack_bootstrap_zip(new_zip)
    elf.save_elf(out_so)
    logger.info(f"Repacked (delta {delta:+} bytes)")

def do_convert_to_64(in32: str, out64: str):
    """Convert a 32-bit ELF to 64-bit."""
    in_path = Path(in32)
    with open(in_path, 'rb') as f:
        elf32 = ELF(f.read())
    if elf32.is64:
        logger.info("Already 64-bit")
        return
    data64 = convert_32_to_64(elf32)
    out_path = Path(out64)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, 'wb') as f:
        f.write(data64)
    logger.info(f"Converted to {out64}")


# --------------------------------------------------------------------------- #
# Interactive mode
# --------------------------------------------------------------------------- #
def interactive():
    """Run the interactive ELF editor menu."""
    print("=" * 80)
    print("ELF/.so Swiss Army Knife - Interactive Mode v5.0")
    print("=" * 80)
    path_str = input("\nPath to ELF file: ").strip()
    path = Path(path_str)
    if not path.is_file():
        logger.error("File not found")
        return
    with open(path, 'rb') as f:
        data = bytearray(f.read())
    elf = ELF(data)
    logger.info(f"Loaded {len(data)} bytes")

    # === AUTO-EXTRACT ALL ZIPs TO CWD ===
    try:
        zips = elf.find_all_embedded_zips()
        if zips:
            base_name = path.stem
            logger.info(f"\nFound {len(zips)} embedded ZIP(s). Extracting to current directory...")
            for i, (offset, length) in enumerate(zips):
                zip_name = f"{base_name}_zip_{i}.zip"
                with open(zip_name, 'wb') as f:
                    f.write(elf.data[offset:offset + length])
                logger.info(f"  [{i}] {zip_name} ({length / 1024 / 1024:.2f} MB)")
            logger.info("Extraction complete.")
    except Exception as e:
        logger.error(f"ZIP scan failed: {e}")

    while True:
        print("\n" + "-" * 80)
        print(" MENU")
        print("-" * 80)
        print(" 1) Show full info")
        print(" 2) Hex-dump region")
        print(" 3) Patch bytes (hex)")
        print(" 4) Patch string")
        print(" 5) Rename dynamic symbol")
        print(" 6) Save to new file")
        print(" 7) Repack embedded ZIP")
        print(" 8) Convert 32 to 64 bit (experimental)")
        print(" 9) Exit")
        print("-" * 80)
        choice = input("Choice: ").strip()

        try:
            if choice == '1':
                print_info(elf)
            elif choice == '2':
                off = int(input("Offset (hex/dec): "), 0)
                ln  = int(input("Length (default 256): ") or "256")
                print(elf.hexdump(off, ln))
            elif choice == '3':
                off = int(input("Offset (hex/dec): "), 0)
                hx  = input("New bytes (hex, spaces ok): ").strip()
                patch_bytes(elf.data, off, hx)
                print("Patched")
            elif choice == '4':
                old = input("Old string: ")
                new = input("New string (<= old length): ")
                msg = patch_string(elf.data, elf, old, new)
                print(msg)
            elif choice == '5':
                old = input("Old symbol name: ")
                new = input("New symbol name (<= old length): ")
                msg = patch_symbol_name(elf.data, elf, old, new)
                print(msg)
            elif choice == '6':
                out = input("Output path: ").strip()
                elf.save_elf(out)
                logger.info(f"Saved to {out}")
            elif choice == '7':
                new_zip = input("Path to new ZIP: ").strip()
                delta = elf.repack_bootstrap_zip(new_zip)
                logger.info(f"Repacked (+{delta} bytes). Use option 6 to save.")
            elif choice == '8':
                if elf.is64:
                    logger.info("Already 64-bit")
                else:
                    # Fix: Create new ELF instance instead of modifying data directly
                    new_data = convert_32_to_64(elf)
                    elf = ELF(new_data)
                    logger.info("Converted. Use option 6 to save.")
            elif choice == '9':
                print("Goodbye!")
                break
            else:
                logger.warning("Invalid choice")
        except Exception as e:
            logger.error(f"Error: {e}")


# --------------------------------------------------------------------------- #
# CLI entry point
# --------------------------------------------------------------------------- #
def cli(argv: List[str]):
    """
    Main CLI entry point with argparse support.

    Args:
        argv: Command-line arguments
    """
    parser = argparse.ArgumentParser(
        description='ELF/.so Swiss Army Knife - Parse, analyze, and modify ELF binaries',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s file.so                          # Show info and extract ZIPs
  %(prog)s --interactive                    # Interactive mode
  %(prog)s --hexdump file.so 0x1000 256     # Hexdump at offset
  %(prog)s --patch file.so 0x100 "41424344" --output patched.so
  %(prog)s --strpatch file.so "old" "new" --output modified.so
        """
    )

    parser.add_argument('file', nargs='?', help='ELF file to analyze')
    parser.add_argument('-i', '--interactive', action='store_true',
                        help='Run in interactive mode')
    parser.add_argument('--hexdump', nargs=2, metavar=('OFFSET', 'LENGTH'),
                        help='Display hexdump at offset')
    parser.add_argument('--patch', nargs=2, metavar=('OFFSET', 'HEXBYTES'),
                        help='Patch bytes at offset')
    parser.add_argument('--strpatch', nargs=2, metavar=('OLD', 'NEW'),
                        help='Patch string in ELF')
    parser.add_argument('--sympatch', nargs=2, metavar=('OLD', 'NEW'),
                        help='Rename dynamic symbol')
    parser.add_argument('--repack', nargs=2, metavar=('NEW_ZIP', 'OUTPUT'),
                        help='Repack embedded ZIP')
    parser.add_argument('--convert64', metavar='OUTPUT',
                        help='Convert 32-bit to 64-bit')
    parser.add_argument('-o', '--output', help='Output file path')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Enable verbose logging')

    args = parser.parse_args(argv[1:])

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    # Interactive mode
    if args.interactive:
        interactive()
        return

    # Simple info + extract mode (original behavior)
    if args.file and not any([args.hexdump, args.patch, args.strpatch,
                               args.sympatch, args.repack, args.convert64]):
        path = Path(args.file)
        if not path.is_file():
            logger.error(f"File not found: {args.file}")
            return

        try:
            with open(path, 'rb') as f:
                data = bytearray(f.read())
            elf = ELF(data)
            print_info(elf)
        except ValueError as e:
            logger.error(f"Error parsing ELF file: {e}")
            return
        except Exception as e:
            logger.error(f"Unexpected error: {e}")
            if args.verbose:
                import traceback
                traceback.print_exc()
            return

        # Auto-extract to CWD
        try:
            zips = elf.find_all_embedded_zips()
            if zips:
                base = path.stem
                logger.info(f"\nExtracting {len(zips)} ZIP(s) to current directory...")
                for i, (off, sz) in enumerate(zips):
                    zip_path = f"{base}_zip_{i}.zip"
                    with open(zip_path, 'wb') as f:
                        f.write(elf.data[off:off + sz])
                    logger.info(f"  {zip_path}")
        except Exception as e:
            logger.error(f"Auto-extract failed: {e}")
        return

    # Command-based operations
    if not args.file:
        parser.print_help()
        return

    try:
        if args.hexdump:
            offset = int(args.hexdump[0], 0)
            length = int(args.hexdump[1])
            do_hexdump(args.file, offset, length)

        elif args.patch:
            offset = int(args.patch[0], 0)
            hexstr = args.patch[1]
            do_patch(args.file, offset, hexstr, args.output)

        elif args.strpatch:
            old, new = args.strpatch
            do_strpatch(args.file, old, new, args.output)

        elif args.sympatch:
            old, new = args.sympatch
            do_sympatch(args.file, old, new, args.output)

        elif args.repack:
            new_zip, output = args.repack
            do_bootstrap_repack(args.file, new_zip, output)

        elif args.convert64:
            do_convert_to_64(args.file, args.convert64)

    except Exception as e:
        logger.error(f"Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()


if __name__ == '__main__':
    cli(sys.argv)
