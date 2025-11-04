# Termux Bootstrap Repacking Guide

This guide explains how to modify and repack Termux bootstrap files using `elf_so_ce.py`.

## What is a Termux Bootstrap?

Termux bootstraps are `.so` files (shared libraries) that contain an embedded ZIP archive with the complete Termux filesystem. These are typically named:
- `libtermux-bootstrap.so`
- `bootstrap-aarch64.so`
- `bootstrap-arm.so`
- `bootstrap-x86_64.so`
- `bootstrap-i686.so`

The embedded ZIP contains all the binaries, libraries, and configuration files needed for Termux to function.

## Prerequisites

- Python 3.6 or higher
- `elf_so_ce.py` - ELF parser and repacker
- `symlinks.py` - Symlink creator for bootstrap contents
- Sufficient disk space (bootstraps can be 40+ MB)

## Complete Workflow

### Step 1: Extract the Embedded ZIP

When you run `elf_so_ce.py` on a bootstrap file, it automatically extracts all embedded ZIPs to the current directory:

```bash
# This will extract embedded ZIPs automatically
./elf_so_ce.py libtermux-bootstrap.so
```

Output:
```
Found 1 embedded ZIP(s). Extracting to current directory...
  [0] libtermux-bootstrap_zip_0.zip (38.50 MB)
Extraction complete.
```

### Step 2: Extract the ZIP Contents

Now extract the ZIP file to modify its contents:

```bash
unzip libtermux-bootstrap_zip_0.zip -d bootstrap_extracted/
cd bootstrap_extracted/
```

### Step 3: Modify the Bootstrap Contents

Make your desired changes to the extracted filesystem:

```bash
# Example modifications:
# - Add custom binaries
cp /path/to/custom_tool usr/bin/

# - Modify configuration files
echo "alias ll='ls -lah'" >> etc/bash.bashrc

# - Add custom libraries
cp /path/to/libcustom.so usr/lib/

# - Replace existing files
rm usr/bin/old_tool
cp /path/to/new_tool usr/bin/
```

### Step 4: Handle Symlinks (IMPORTANT!)

Termux bootstraps contain many symlinks that may not be preserved in ZIP files. Use `symlinks.py` to recreate them:

```bash
# If you have a SYMLINKS.txt file from the original extraction:
python3 ../symlinks.py libtermux-bootstrap_zip_0.zip

# Or manually recreate common symlinks:
cd usr/bin/
ln -sf bash sh
ln -sf python3 python
cd ../..
```

**Note**: Symlinks are critical for Termux functionality. Missing symlinks can break package management and core utilities.

### Step 5: Create the New ZIP

Repack the modified contents into a new ZIP file:

```bash
cd bootstrap_extracted/
zip -r ../bootstrap_modified.zip .
cd ..
```

**Important ZIP Options**:
```bash
# Use these options for better compatibility:
zip -r -y ../bootstrap_modified.zip .
# -r: recursive
# -y: store symlinks as symlinks (not as files)
```

### Step 6: Repack into the .so File

Use `elf_so_ce.py` to replace the embedded ZIP in the original `.so` file:

```bash
./elf_so_ce.py --repack bootstrap_modified.zip libtermux-bootstrap-modified.so libtermux-bootstrap.so
```

This will:
- Replace the old embedded ZIP with your modified one
- Adjust the ELF file structure automatically
- Handle size differences between old and new ZIPs

### Step 7: Verify the Repacked File

Verify that the new bootstrap contains your modified ZIP:

```bash
./elf_so_ce.py libtermux-bootstrap-modified.so
```

Check the output for:
- Embedded ZIP size matches your new ZIP
- No parsing errors

### Step 8: Test the Bootstrap (Optional)

If testing in Termux:

```bash
# Backup the original first!
cp $PREFIX/../usr/lib/libtermux-bootstrap.so $PREFIX/../usr/lib/libtermux-bootstrap.so.backup

# Install your modified version
cp libtermux-bootstrap-modified.so $PREFIX/../usr/lib/libtermux-bootstrap.so

# Restart Termux to test
```

**Warning**: Only do this if you know what you're doing! A broken bootstrap can prevent Termux from starting.

## Interactive Mode Workflow

You can also use interactive mode for more control:

```bash
./elf_so_ce.py --interactive
```

Then follow these menu options:
1. Enter path to `libtermux-bootstrap.so`
2. Option 1: Show full info (verify ZIP is detected)
3. Option 7: Repack embedded ZIP
   - Enter path to your modified ZIP
4. Option 6: Save to new file
   - Enter output filename

## Common Use Cases

### 1. Add Custom Binaries

```bash
# Extract → Add binaries → Rezip → Repack
./elf_so_ce.py bootstrap.so
unzip bootstrap_zip_0.zip -d extracted/
cp my_tool extracted/usr/bin/
cd extracted && zip -r ../new.zip . && cd ..
./elf_so_ce.py --repack new.zip bootstrap_modified.so bootstrap.so
```

### 2. Modify Configuration Files

```bash
# Extract → Edit configs → Rezip → Repack
./elf_so_ce.py bootstrap.so
unzip bootstrap_zip_0.zip -d extracted/
nano extracted/etc/bash.bashrc
cd extracted && zip -r ../new.zip . && cd ..
./elf_so_ce.py --repack new.zip bootstrap_modified.so bootstrap.so
```

### 3. Update Libraries

```bash
# Extract → Replace libs → Rezip → Repack
./elf_so_ce.py bootstrap.so
unzip bootstrap_zip_0.zip -d extracted/
cp /path/to/updated_lib.so extracted/usr/lib/
cd extracted && zip -r ../new.zip . && cd ..
./elf_so_ce.py --repack new.zip bootstrap_modified.so bootstrap.so
```

## Troubleshooting

### ZIP Size Increased Too Much

If your modified ZIP is significantly larger:
- The tool handles size differences automatically
- Large increases may affect loading times
- Consider compressing more aggressively: `zip -r -9 new.zip .`

### Symlinks Not Working

If symlinks are broken after repacking:
- Use `zip -y` option to preserve symlinks
- Manually verify symlinks: `ls -la extracted/usr/bin/ | grep '\->'`
- Use `symlinks.py` to recreate them from SYMLINKS.txt

### "No embedded ZIP found" Error

If the tool can't find the ZIP:
- Verify it's a Termux bootstrap file: `file bootstrap.so`
- Check for ZIP signature: `strings bootstrap.so | grep -i "PK"`
- The file may be stripped or compressed differently

### Permission Denied

If you can't write files:
- Ensure you have write permissions in the directory
- Try running from a directory you own: `cd ~ && ./elf_so_ce.py ...`

### Bootstrap Won't Boot After Modification

If Termux fails to start after replacing the bootstrap:
1. Restore the backup: `cp bootstrap.so.backup bootstrap.so`
2. Check that all symlinks are intact
3. Verify no critical files were deleted
4. Test your modifications on a copy first

## File Structure Reference

Typical Termux bootstrap ZIP structure:
```
.
├── bin/           # Essential binaries (busybox, etc.)
├── etc/           # Configuration files
│   ├── bash.bashrc
│   ├── profile
│   └── ...
├── include/       # Header files
├── lib/           # Shared libraries
├── libexec/       # Helper executables
├── share/         # Shared data files
│   ├── man/       # Manual pages
│   ├── terminfo/  # Terminal info
│   └── ...
├── tmp/           # Temporary files
└── var/           # Variable data
    ├── cache/
    ├── lib/
    └── log/
```

## Important Files to Preserve

- `usr/bin/sh` → symlink to bash
- `usr/bin/python` → symlink to python3
- `usr/lib/*.so` → all shared libraries
- `etc/bash.bashrc` → Termux environment setup
- `etc/profile` → Login shell configuration

## Best Practices

1. **Always backup** the original bootstrap before modifying
2. **Test in a safe environment** before deploying to production
3. **Document your changes** - keep notes on what you modified
4. **Preserve symlinks** - use proper ZIP options or `symlinks.py`
5. **Verify file permissions** - maintain executable bits on binaries
6. **Keep size reasonable** - larger bootstraps slow down Termux startup
7. **Version control** - track different bootstrap versions

## Security Considerations

- Only modify bootstraps from trusted sources
- Verify checksums of the original bootstrap
- Be cautious when adding third-party binaries
- Review all changes before repacking
- Test in an isolated environment first

## Additional Resources

- Termux GitHub: https://github.com/termux/termux-app
- Termux Wiki: https://wiki.termux.com/
- ELF Specification: https://refspecs.linuxfoundation.org/elf/

## Credits

- Tool developed by **The Elite**
- Developed using **Termux** on Android
