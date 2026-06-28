"""
Database manager for known malware signatures (hash fingerprints).

This module handles loading, adding, and validating SHA-256 signatures stored
in a JSON format database. It ensures that only properly formatted SHA-256 strings
are trusted and loaded, skipping and warning about any corrupted entries.
"""

import json
import os
import re
from datetime import datetime
from typing import Dict, Any

# Centralized configuration imports
from config import SIGNATURE_DB_PATH

# Regular expression to match a valid 64-character SHA-256 hexadecimal string
SHA256_REGEX = re.compile(r"^[0-9a-fA-F]{64}$")

def validate_sha256(file_hash: str) -> bool:
    """
    Validates if a string is a properly formatted SHA-256 signature.

    A valid SHA-256 hash consists of exactly 64 hexadecimal characters (0-9, a-f).

    Args:
        file_hash (str): The hash string to validate.

    Returns:
        bool: True if it is a valid format, False otherwise.
    """
    if not isinstance(file_hash, str):
        return False
    return bool(SHA256_REGEX.match(file_hash))

def load_signatures() -> Dict[str, Dict[str, Any]]:
    """
    Loads signatures from the database (JSON file).

    If the signatures file doesn't exist, this function will automatically initialize
    an empty database structure so the application doesn't crash on start. It also
    validates that each database entry has a valid hash structure, filtering out anomalies.

    Returns:
        Dict[str, Dict[str, Any]]: A dictionary mapping valid lowercase SHA-256 hashes
                                   to their details: { "hash": {"label": str, "added_on": str} }
    """
    # Ensure database folder exists
    db_dir = os.path.dirname(SIGNATURE_DB_PATH)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

    # Initialize empty signature file if it doesn't exist
    if not os.path.exists(SIGNATURE_DB_PATH):
        try:
            with open(SIGNATURE_DB_PATH, "w", encoding="utf-8") as f:
                json.dump({"signatures": []}, f, indent=2)
        except Exception as e:
            print(f"[ERROR] Could not create database file: {e}")
            return {}

    try:
        with open(SIGNATURE_DB_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, IOError) as e:
        print(f"[WARNING] Signature database at {SIGNATURE_DB_PATH} is corrupted/unreadable: {e}. Starting fresh.")
        return {}

    signatures_list = data.get("signatures", [])
    valid_signatures = {}

    for entry in signatures_list:
        if not isinstance(entry, dict):
            print(f"[WARNING] Skipping invalid signature record format: {entry}")
            continue

        file_hash = entry.get("hash", "").strip().lower()
        label = entry.get("label", "Unknown-Threat").strip()
        added_on = entry.get("added_on", "Unknown").strip()

        # Enforce validation before loading
        if validate_sha256(file_hash):
            valid_signatures[file_hash] = {
                "label": label,
                "added_on": added_on
            }
        else:
            print(f"[WARNING] Skipping malformed SHA-256 hash in database: '{file_hash}'")

    return valid_signatures

def add_signature(file_hash: str, label: str) -> bool:
    """
    Adds a new hash signature to the database file.

    Validates that the hash matches the SHA-256 pattern, prevents duplicates,
    and saves the database back to disk.

    Args:
        file_hash (str): The SHA-256 hash of the file.
        label (str): A descriptive name for the fake malware threat family.

    Returns:
        bool: True if the signature was successfully validated and added; False otherwise.
    """
    file_hash = file_hash.strip().lower()
    label = label.strip()

    if not validate_sha256(file_hash):
        print(f"[ERROR] Cannot add signature. '{file_hash}' is not a valid 64-char SHA-256 hex string.")
        return False

    # Check database directory and ensure database file exists
    db_dir = os.path.dirname(SIGNATURE_DB_PATH)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

    data = {"signatures": []}
    if os.path.exists(SIGNATURE_DB_PATH):
        try:
            with open(SIGNATURE_DB_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            pass  # If file cannot be loaded, we will overwrite with empty database

    signatures_list = data.get("signatures", [])

    # Check for duplicates
    for entry in signatures_list:
        if isinstance(entry, dict) and entry.get("hash", "").strip().lower() == file_hash:
            print(f"[INFO] Hash {file_hash} is already in the database (Label: {entry.get('label')}).")
            return False

    # Insert new record
    new_entry = {
        "hash": file_hash,
        "label": label,
        "added_on": datetime.now().strftime("%Y-%m-%d")
    }
    signatures_list.append(new_entry)
    data["signatures"] = signatures_list

    try:
        with open(SIGNATURE_DB_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        print(f"[SUCCESS] Added signature to database: Hash={file_hash[:8]}... | Label={label}")
        return True
    except IOError as e:
        print(f"[ERROR] Failed to write database: {e}")
        return False

def delete_signature(file_hash: str) -> bool:
    """
    Deletes a hash signature from the database file.

    Args:
        file_hash (str): The SHA-256 hash of the signature to remove.

    Returns:
        bool: True if the signature was successfully deleted; False otherwise.
    """
    file_hash = file_hash.strip().lower()

    if not validate_sha256(file_hash):
        print(f"[ERROR] Cannot delete signature. '{file_hash}' is not a valid 64-char SHA-256 hex string.")
        return False

    if not os.path.exists(SIGNATURE_DB_PATH):
        print(f"[ERROR] Database file does not exist at {SIGNATURE_DB_PATH}.")
        return False

    try:
        with open(SIGNATURE_DB_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[ERROR] Failed to load database for deletion: {e}")
        return False

    signatures_list = data.get("signatures", [])
    new_signatures_list = []
    deleted = False

    for entry in signatures_list:
        if isinstance(entry, dict) and entry.get("hash", "").strip().lower() == file_hash:
            deleted = True
            continue
        new_signatures_list.append(entry)

    if not deleted:
        print(f"[INFO] Hash {file_hash} was not found in the database.")
        return False

    data["signatures"] = new_signatures_list

    try:
        with open(SIGNATURE_DB_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        print(f"[SUCCESS] Deleted signature from database: Hash={file_hash[:8]}...")
        return True
    except IOError as e:
        print(f"[ERROR] Failed to write database: {e}")
        return False
