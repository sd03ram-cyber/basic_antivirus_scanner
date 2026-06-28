"""
Antivirus scanning engine for the Basic Antivirus Scanner.

Implements the hashing and comparison logic. Reads files in chunks to ensure memory
efficiency (crucial for large files) and walks folder trees to scan each file.
Handles common OS and file access exceptions gracefully to prevent crashes.
"""

import hashlib
import os
from typing import List, Dict, Any

# Internal imports
from config import HASH_ALGORITHM
from signature_db import load_signatures
from logger import log_event

def compute_file_hash(filepath: str) -> str:
    """
    Computes the cryptographic hash of a file's content in a chunked manner.

    WHY CHUNKED FILE READING?
    If we read a large file (e.g., a 1 GB video or archive) into memory all at once using
    file.read(), the computer's RAM will spike by 1 GB. If multiple files are scanned,
    or memory is constrained, this can crash the program with an Out-of-Memory (OOM) error.
    By reading the file in small, fixed-size chunks (e.g., 64 KB = 65,536 bytes), we keep
    the memory footprint capped at exactly 64 KB at any given instant, regardless of
    the actual file size on disk.

    Args:
        filepath (str): The path to the file to hash.

    Returns:
        str: The hexadecimal digest of the hash.
    """
    hasher = hashlib.new(HASH_ALGORITHM)
    chunk_size = 65536  # 64 KB chunks

    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)

    return hasher.hexdigest()

def scan_folder(folder_path: str, check_cancel_func = None, progress_callback = None) -> List[Dict[str, Any]]:
    """
    Recursively scans all files in a folder, comparing their hashes against the signature database.

    Gracefully catches and logs file-system errors (like permission issues, missing files,
    or race conditions where a file is deleted mid-scan) so that the entire scan does not abort.
    Supports a cancellation callback function to stop the scan early, and a progress callback
    to report live updates.

    Args:
        folder_path (str): The relative or absolute path of the folder to scan.
        check_cancel_func (Callable): Optional function returning True if scan should be aborted.
        progress_callback (Callable): Optional function taking (filepath, result_dict) for real-time logs.

    Returns:
        List[Dict[str, Any]]: A list of dictionaries representing result records for all successfully scanned files:
                              [{"filepath": str, "size": int, "hash": str, "status": str, "label": str}]
    """
    results = []
    signatures = load_signatures()

    if not os.path.exists(folder_path):
        print(f"[ERROR] Scan directory '{folder_path}' does not exist.")
        log_event(f"[ERROR] Scan failed. Folder '{folder_path}' not found.")
        return results

    log_event(f"Starting directory scan: '{os.path.abspath(folder_path)}'")

    # Walk the directory tree (recursively scanning all subfolders)
    for root, _, files in os.walk(folder_path):
        for filename in files:
            # Check for early cancellation request
            if check_cancel_func and check_cancel_func():
                print("[INFO] Scan cancelled by user.")
                log_event("Scan aborted by user cancellation request.")
                return results

            filepath = os.path.join(root, filename)
            
            # Fire progress callback (detection start)
            if progress_callback:
                progress_callback(filepath, None)

            try:
                # Retrieve file size
                file_size = os.path.getsize(filepath)
                
                # Compute SHA-256 signature
                file_hash = compute_file_hash(filepath)

                # Check signature database for matching bad hashes
                if file_hash in signatures:
                    label = signatures[file_hash]["label"]
                    status = "malicious"
                    print(f"[FLAGGED] {filepath} ... MALICIOUS (Matched: {label})")
                else:
                    label = None
                    status = "clean"
                    print(f"[SCANNING] {filepath} ... CLEAN")

                result = {
                    "filepath": filepath,
                    "size": file_size,
                    "hash": file_hash,
                    "status": status,
                    "label": label
                }
                results.append(result)
                
                # Fire progress callback with final file result record
                if progress_callback:
                    progress_callback(filepath, result)

            except PermissionError:
                print(f"[WARNING] Skipping {filepath} ... PERMISSION DENIED")
                log_event(f"[WARNING] Access denied for scanning: '{filepath}'")
            except FileNotFoundError:
                # Handles race condition where a temporary file disappears during walk
                print(f"[WARNING] Skipping {filepath} ... FILE NOT FOUND (disappeared mid-scan)")
                log_event(f"[WARNING] File disappeared during walk: '{filepath}'")
            except Exception as e:
                # Catch-all for any other unanticipated OS or IO errors
                print(f"[WARNING] Skipping {filepath} ... ERROR: {e}")
                log_event(f"[WARNING] Failed to scan '{filepath}': {e}")

    return results
