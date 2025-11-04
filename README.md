# ELF/.so Swiss Army Knife
  AKA TermuxBootstrapsRepacker

A comprehensive Python tool for parsing, analyzing, and modifying ELF (Executable and Linkable Format) binaries including shared libraries (.so files).

## Features

- **ELF Analysis**: Parse and display detailed information about ELF headers, program headers, section headers, and dynamic sections
- **Embedded ZIP Detection**: Automatically detect and extract embedded ZIP archives from ELF files
- **Binary Patching**: Patch bytes at specific offsets using hex values
- **String Patching**: Replace strings in ELF string tables (.dynstr, .strtab)
- **Symbol Renaming**: Rename dynamic symbols in the symbol table
- **ZIP Repacking**: Replace embedded ZIP archives within ELF files
- **32-to-64 Conversion**: Experimental conversion of 32-bit ELF files to 64-bit (ARM→AArch64, x86→x86-64)
- **Hexdump Utility**: Display formatted hexdumps of any region in the file
- **Interactive Mode**: User-friendly interactive menu for all operations

## Requirements

- Python 3.6 or higher
- Standard library only (no external dependencies)

## Installation

### From Source

```bash
git clone https://github.com/yourusername/elf_so_ce.git
cd elf_so_ce
python3 setup.py install
```

### Direct Usage

```bash
chmod +x elf_so_ce.py
./elf_so_ce.py --help
```

## Usage

### Command Line Interface

```bash
# Display ELF info and auto-extract embedded ZIPs
./elf_so_ce.py libexample.so

# Interactive mode
./elf_so_ce.py --interactive

# Hexdump at offset 0x1000, 256 bytes
./elf_so_ce.py --hexdump libexample.so 0x1000 256

# Patch bytes at offset 0x100
./elf_so_ce.py --patch libexample.so 0x100 "41424344" --output patched.so

# Patch a string
./elf_so_ce.py --strpatch libexample.so "old_string" "new_str" --output modified.so

# Rename a dynamic symbol
./elf_so_ce.py --sympatch libexample.so "old_symbol" "new_symbol" --output renamed.so

# Repack embedded ZIP
./elf_so_ce.py --repack libexample.so new_bootstrap.zip output.so

# Convert 32-bit to 64-bit
./elf_so_ce.py --convert64 lib32.so lib64.so

# Verbose output
./elf_so_ce.py -v libexample.so
```

### Interactive Mode

Launch interactive mode for a guided experience:

```bash
./elf_so_ce.py --interactive
```

Interactive menu options:
1. Show full ELF info
2. Hex-dump region
3. Patch bytes (hex)
4. Patch string
5. Rename dynamic symbol
6. Save to new file
7. Repack embedded ZIP
8. Convert 32 to 64 bit
9. Exit

### Python API

```python
from elf_so_ce import ELF

# Load an ELF file
with open('libexample.so', 'rb') as f:
    elf = ELF(f.read())

# Access ELF information
print(f"Class: {'64-bit' if elf.is64 else '32-bit'}")
print(f"Machine: {elf.hdr.e_machine}")

# Find embedded ZIPs
zips = elf.find_all_embedded_zips()
for i, (offset, size) in enumerate(zips):
    print(f"ZIP {i}: offset=0x{offset:x}, size={size} bytes")

# Patch bytes
from elf_so_ce import patch_bytes
patch_bytes(elf.data, 0x1000, b'\x90\x90\x90\x90')

# Save modified ELF
elf.save_elf('modified.so')
```

## Termux Bootstrap Repacking

This tool is particularly useful for modifying Termux bootstrap files. The repository includes `symlinks.py` to help preserve symlinks during the repack process.

### Quick Start

```bash
# 1. Extract the embedded ZIP from a Termux bootstrap
./elf_so_ce.py libtermux-bootstrap.so

# 2. Unzip and modify the contents
unzip libtermux-bootstrap_zip_0.zip -d bootstrap/
cd bootstrap/
# Make your modifications here...
cd ..

# 3. Rezip the modified contents
cd bootstrap && zip -r -y ../bootstrap_modified.zip . && cd ..

# 4. Repack into the .so file
./elf_so_ce.py --repack bootstrap_modified.zip output.so libtermux-bootstrap.so

# 5. (Optional) Recreate symlinks using the helper script
python3 symlinks.py bootstrap_modified.zip
```

### Included Helper Script

- **symlinks.py** - Recreates symlinks from extracted Termux bootstrap ZIPs

```bash
python3 symlinks.py libtermux-bootstrap_zip_0.zip
```

For a complete step-by-step guide, see [docs/TERMUX_BOOTSTRAP_GUIDE.md](docs/TERMUX_BOOTSTRAP_GUIDE.md)

## Features in Detail

### ELF Information Display

Displays comprehensive information about:
- ELF header (class, type, machine, entry point)
- Program headers (segments)
- Section headers
- Dynamic section entries
- Dynamic symbols
- Relocations
- Embedded ZIP archives

### Embedded ZIP Handling

The tool automatically scans for and extracts embedded ZIP files commonly found in Android native libraries and bootstrapped binaries. When you run the tool on an ELF file containing embedded ZIPs, they are automatically extracted to the current directory with names like `filename_zip_0.zip`.

### Binary Patching

- **Byte Patching**: Replace bytes at any offset with hex-encoded data
- **String Patching**: Replace strings in .dynstr or .strtab tables (new string must be ≤ old string length)
- **Symbol Patching**: Rename dynamic symbols (new name must be ≤ old name length)

### ZIP Repacking

Replace the first embedded ZIP archive in an ELF file with a new ZIP file. The tool automatically handles size differences by adjusting the binary accordingly.

## Use Cases

- **Termux Bootstrap Repacking**: Modify and repack Termux bootstrap files with custom binaries, libraries, or configurations
- **Reverse Engineering**: Analyze binary structure and dependencies
- **Security Research**: Examine shared library internals
- **Android Development**: Extract and modify embedded resources in native libraries
- **Binary Modification**: Patch binaries for testing or compatibility
- **Forensics**: Extract embedded archives from suspicious binaries

## Architecture Support

- **32-bit**: x86, ARM
- **64-bit**: x86-64, AArch64
- **Endianness**: Little-endian and big-endian

## Limitations

- String and symbol patching require new values to be equal or shorter than original values
- 32-to-64 bit conversion is experimental and may not work for all binaries
- Section header modifications are not yet supported

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.

## License

MIT License - see LICENSE file for details

## Security Notice

This tool is intended for legitimate security research, reverse engineering, and development purposes. Users are responsible for ensuring they have proper authorization before analyzing or modifying any binaries.

## Author

Created by **The Elite**

## Acknowledgments

- Developed and tested using **Termux** - the powerful Android terminal emulator and Linux environment
- Built with understanding of the ELF specification and common binary analysis needs
- Special thanks to the Termux project for providing an excellent development platform on Android
