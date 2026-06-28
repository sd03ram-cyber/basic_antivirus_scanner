"""
Basic Antivirus Scanner (Signature Scanner) - Main Entry Point.

This module controls execution. It checks for command-line arguments to support
non-interactive usage (useful for automation, scripts, or scheduled tasks) and otherwise
displays an interactive CLI console menu.
"""

import argparse
import os
import sys
import time
from typing import List, Dict, Any

# Internal project modules
from config import SCAN_FOLDER, LOG_FILE_PATH
from signature_db import load_signatures, add_signature, validate_sha256
from scanner import compute_file_hash, scan_folder
from quarantine import load_manifest, quarantine_file, restore_file
from logger import log_event, log_scan_summary

def run_interactive_scan() -> None:
    """
    Orchestrates the full scan routine interactively.

    Prompts the user for a path, invokes the scanner, shows live progress,
    asks for quarantine approval if threats are detected, and logs the results.
    """
    print("\n--- Run Full Scan ---")
    custom_path = input(f"Enter folder to scan (leave empty for default '{SCAN_FOLDER}'): ").strip()
    folder_to_scan = custom_path if custom_path else SCAN_FOLDER

    if not os.path.exists(folder_to_scan):
        print(f"[ERROR] The folder '{folder_to_scan}' does not exist.")
        return

    print(f"Scanning target directory: {os.path.abspath(folder_to_scan)}")
    
    start_time = time.time()
    results = scan_folder(folder_to_scan)
    duration = time.time() - start_time

    flagged_files = [r for r in results if r["status"] == "malicious"]
    quarantined_count = 0

    if flagged_files:
        print(f"\n[ALERT] Found {len(flagged_files)} potentially malicious file(s)!")
        confirm = input(f"Move these {len(flagged_files)} file(s) to quarantine? (y/n): ").strip().lower()
        
        if confirm == 'y':
            for record in flagged_files:
                success = quarantine_file(record["filepath"], record["label"])
                if success:
                    quarantined_count += 1
        else:
            print("[INFO] Quarantine action cancelled. Threat files left in place.")
    else:
        print("\n[INFO] Scan completed. No threats detected.")

    # Generate log and console summaries
    log_scan_summary(results, duration, quarantined_count)

def view_signatures() -> None:
    """
    Displays the current signature database records in a tabular format.
    """
    print("\n--- Signature Database ---")
    signatures = load_signatures()

    if not signatures:
        print("No signatures registered in the database.")
        return

    # Print clean table header
    print(f"{'SHA-256 HASH':<66} | {'THREAT LABEL':<25} | {'ADDED ON':<10}")
    print("-" * 107)
    
    for file_hash, metadata in signatures.items():
        print(f"{file_hash:<66} | {metadata['label']:<25} | {metadata['added_on']:<10}")
        
    print(f"\nTotal: {len(signatures)} threat fingerprint(s) registered.")

def add_signature_manually() -> None:
    """
    Allows user to input a raw SHA-256 hex string and a custom label to the database.
    """
    print("\n--- Add New Signature Manually ---")
    file_hash = input("Enter SHA-256 hash string (64 characters): ").strip()
    
    if not validate_sha256(file_hash):
        print("[ERROR] Invalid SHA-256 format. Must be exactly 64 hex characters (0-9, a-f).")
        return

    label = input("Enter descriptive threat label (e.g. Test-Trojan-Demo): ").strip()
    if not label:
        label = "Manual-Entry"

    add_signature(file_hash, label)

def add_signature_from_file() -> None:
    """
    Calculates the current cryptographic hash of a local file and registers it as a threat.
    This enables users to test scanning with safe files.
    """
    print("\n--- Add Signature From File ---")
    filepath = input("Enter absolute or relative path to file: ").strip()

    if not os.path.exists(filepath):
        print(f"[ERROR] File '{filepath}' does not exist.")
        return
    if os.path.isdir(filepath):
        print(f"[ERROR] '{filepath}' is a directory. Signatures can only be computed for files.")
        return

    try:
        file_hash = compute_file_hash(filepath)
        print(f"Computed SHA-256 Fingerprint: {file_hash}")
        
        label = input("Enter descriptive threat label (e.g. Test-Malware-Sample): ").strip()
        if not label:
            label = f"File-Import-{os.path.basename(filepath)}"

        add_signature(file_hash, label)
    except Exception as e:
        print(f"[ERROR] Failed to hash file: {e}")

def view_quarantine_folder() -> None:
    """
    Lists all files currently stored in the quarantine manifest.
    Offers the user an option to restore files back to their original path.
    """
    print("\n--- Quarantine Folder Contents ---")
    manifest = load_manifest()

    if not manifest:
        print("The quarantine directory has no quarantined files.")
        return

    # Print clean table header
    print(f"{'QUARANTINED FILENAME':<40} | {'ORIGINAL FILE PATH':<45} | {'LABEL':<18} | {'ISOLATED DATE':<19}")
    print("-" * 128)
    
    for q_filename, metadata in manifest.items():
        print(f"{q_filename:<40} | {metadata['original_path']:<45} | {metadata['signature_label']:<18} | {metadata['quarantined_at']:<19}")

    restore_choice = input("\nDo you want to restore any file from quarantine? (y/n): ").strip().lower()
    if restore_choice == 'y':
        q_name = input("Enter the EXACT quarantined filename from the list above: ").strip()
        restore_file(q_name)

def view_scan_log() -> None:
    """
    Prints the contents of the local scan_log.txt file to the terminal.
    """
    print(f"\n--- Scan Log History ({LOG_FILE_PATH}) ---")
    
    if not os.path.exists(LOG_FILE_PATH):
        print("No scan log history file found. Perform a scan to create it.")
        return

    try:
        with open(LOG_FILE_PATH, "r", encoding="utf-8") as f:
            logs = f.read()
            if not logs.strip():
                print("Log file is currently empty.")
            else:
                print(logs)
    except IOError as e:
        print(f"[ERROR] Could not read log file: {e}")

def main() -> None:
    """
    Main orchestrator logic. Parsers command line options.
    Defaults to the interactive menu if no execution flags are provided.
    """
    parser = argparse.ArgumentParser(
        description="Basic Antivirus Scanner (Signature Scanner) - Educational Cybersecurity Tool"
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Execute a scanner run immediately on the test files directory and exit."
    )
    parser.add_argument(
        "--add-signature",
        type=str,
        metavar="FILE_PATH",
        help="Compute the hash of the specified file and register it in the signatures database."
    )
    parser.add_argument(
        "--label",
        type=str,
        default=None,
        help="Label to register with the signature (used in combination with --add-signature)."
    )
    parser.add_argument(
        "--quarantine",
        action="store_true",
        help="Automatically quarantine flagged files without prompting (only applicable with --scan)."
    )

    args = parser.parse_args()

    # 1. Non-interactive CLI Mode (Argument driven)
    if args.scan or args.add_signature:
        if args.add_signature:
            filepath = args.add_signature
            if not os.path.exists(filepath):
                print(f"[ERROR] Cannot register signature. File '{filepath}' does not exist.")
                sys.exit(1)

            try:
                file_hash = compute_file_hash(filepath)
                label = args.label if args.label else f"CLI-Added-{os.path.basename(filepath)}"
                success = add_signature(file_hash, label)
                sys.exit(0 if success else 1)
            except Exception as e:
                print(f"[ERROR] Failed to calculate hash for signature entry: {e}")
                sys.exit(1)

        if args.scan:
            print(f"[CLI] Launching automated scan of directory: {SCAN_FOLDER}")
            start_time = time.time()
            results = scan_folder(SCAN_FOLDER)
            duration = time.time() - start_time

            flagged_files = [r for r in results if r["status"] == "malicious"]
            quarantined_count = 0

            if flagged_files:
                if args.quarantine:
                    print(f"\n[CLI] Automatically quarantining {len(flagged_files)} flagged files...")
                    for r in flagged_files:
                        if quarantine_file(r["filepath"], r["label"]):
                            quarantined_count += 1
                else:
                    print(f"\n[ALERT] Found {len(flagged_files)} malicious files.")
                    # Fallback to prompt if terminal supports it, otherwise log warning
                    if sys.stdin.isatty():
                        confirm = input(f"Move {len(flagged_files)} file(s) to quarantine? (y/n): ").strip().lower()
                        if confirm == 'y':
                            for r in flagged_files:
                                if quarantine_file(r["filepath"], r["label"]):
                                    quarantined_count += 1
                    else:
                        print("[WARNING] Non-interactive execution: files were NOT quarantined. Pass --quarantine to auto-isolate.")
            else:
                print("\n[CLI] Scan complete. No threat matches found.")

            log_scan_summary(results, duration, quarantined_count)
            sys.exit(0)

    # 2. Interactive CLI Mode (Looping menu)
    while True:
        print("\n" + "=" * 45)
        print("  ===== Basic Antivirus Scanner =====")
        print("=" * 45)
        print("  1. Run a full scan")
        print("  2. View signature database")
        print("  3. Add a new signature manually")
        print("  4. Add the CURRENT hash of a specific file")
        print("  5. View quarantine folder contents")
        print("  6. View scan log")
        print("  7. Exit")
        print("=" * 45)

        choice = input("Select an option (1-7): ").strip()

        if choice == "1":
            run_interactive_scan()
        elif choice == "2":
            view_signatures()
        elif choice == "3":
            add_signature_manually()
        elif choice == "4":
            add_signature_from_file()
        elif choice == "5":
            view_quarantine_folder()
        elif choice == "6":
            view_scan_log()
        elif choice == "7":
            print("\n[INFO] Exiting Simulation. Stay safe!")
            break
        else:
            print("\n[ERROR] Invalid menu choice. Please select a number from 1 to 7.")

if __name__ == "__main__":
    main()
