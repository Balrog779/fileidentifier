# file_identifier.py
# -------------------------------------------------------
# File Type Identifier
# Reads the actual bytes of a file to determine its true
# type — regardless of what the file extension says.
# -------------------------------------------------------

import magic       # Library that reads magic bytes
import os          # For checking if the file exists
import sys         # For reading command-line arguments
import hashlib     # For generating a file hash (fingerprint)


def get_file_type(filepath):
    """
    Uses python-magic to read the magic bytes of a file
    and return a human-readable description of its type.
    """
    mime = magic.Magic(mime=True)         # MIME type e.g. "application/pdf"
    description = magic.Magic()           # Full description e.g. "PDF document, version 1.4"

    mime_type = mime.from_file(filepath)
    file_desc = description.from_file(filepath)

    return mime_type, file_desc


def get_file_hash(filepath):
    """
    Generates an MD5 and SHA256 hash of the file.
    Hashes are unique fingerprints — useful for comparing
    files against known malware signature databases.
    """
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:       # "rb" = read binary (raw bytes)
        for chunk in iter(lambda: f.read(4096), b""):
            md5.update(chunk)
            sha256.update(chunk)

    return md5.hexdigest(), sha256.hexdigest()


def get_magic_bytes(filepath, num_bytes=16):
    """
    Reads and displays the first N bytes of the file in
    both hexadecimal and ASCII — so you can see the raw
    signature yourself.
    """
    with open(filepath, "rb") as f:
        raw = f.read(num_bytes)

    hex_str = " ".join(f"{b:02X}" for b in raw)    # e.g. "25 50 44 46"
    ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)  # printable chars only

    return hex_str, ascii_str


def analyze_file(filepath):
    """
    Main analysis function — ties everything together
    and prints a formatted report for a single file.
    """
    # Check the file actually exists
    if not os.path.isfile(filepath):
        print(f"[ERROR] File not found: {filepath}")
        return

    file_size = os.path.getsize(filepath)         # Size in bytes
    extension = os.path.splitext(filepath)[1]     # e.g. ".pdf"

    mime_type, file_desc = get_file_type(filepath)
    md5_hash, sha256_hash = get_file_hash(filepath)
    hex_bytes, ascii_bytes = get_magic_bytes(filepath)

    # --- Print the report ---
    print("\n" + "="*60)
    print(f"  FILE ANALYSIS REPORT")
    print("="*60)
    print(f"  Path       : {filepath}")
    print(f"  Extension  : {extension if extension else '(none)'}")
    print(f"  Size       : {file_size:,} bytes")
    print("-"*60)
    print(f"  MIME Type  : {mime_type}")
    print(f"  Description: {file_desc}")
    print("-"*60)
    print(f"  Magic Bytes (hex)  : {hex_bytes}")
    print(f"  Magic Bytes (ASCII): {ascii_bytes}")
    print("-"*60)
    print(f"  MD5    : {md5_hash}")
    print(f"  SHA256 : {sha256_hash}")

    # --- Mismatch warning ---
    # Map common extensions to their expected MIME types
    expected_mime = {
        ".pdf":  "application/pdf",
        ".png":  "image/png",
        ".jpg":  "image/jpeg",
        ".jpeg": "image/jpeg",
        ".zip":  "application/zip",
        ".exe":  "application/x-dosexec",
        ".txt":  "text/plain",
        ".py":   "text/x-python",
    }

    if extension in expected_mime:
        if expected_mime[extension] != mime_type:
            print("\n  ⚠️  WARNING: Extension/content mismatch!")
            print(f"     Extension suggests : {extension}")
            print(f"     Actual type is     : {mime_type}")
            print("     This file may be disguised or corrupted.")
    print("="*60 + "\n")


# --- Entry point ---
# This block runs when you execute the script directly.
# sys.argv is the list of command-line arguments.
# sys.argv[0] = the script name itself
# sys.argv[1] = the first argument you pass (the file path)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 file_identifier.py <path-to-file>")
        print("Example: python3 file_identifier.py ~/Downloads/invoice.pdf")
        sys.exit(1)

    target = sys.argv[1]
    analyze_file(target)