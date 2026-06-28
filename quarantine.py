"""
Quarantine manager for isolating flagged files safely.

This module handles moving flagged files to the quarantine directory to isolate
them without deleting them permanently. It appends a filename-safe timestamp
to prevent collisions and keeps metadata inside `quarantine/manifest.json`
to enable restoring the files later.
"""

import json
import os
import shutil
from typing import Dict, Any

# Internal imports
from config import QUARANTINE_FOLDER
from utils import get_timestamp, get_timestamp_flat
from logger import log_event

# File path to the quarantine metadata registry
MANIFEST_PATH = os.path.join(QUARANTINE_FOLDER, "manifest.json")

def load_manifest() -> Dict[str, Any]:
    """
    Loads the quarantine manifest dictionary from manifest.json.

    If the manifest does not exist, it initializes an empty JSON object.

    Returns:
        Dict[str, Any]: Mapping of quarantined filenames to metadata dictionaries.
    """
    if not os.path.exists(QUARANTINE_FOLDER):
        os.makedirs(QUARANTINE_FOLDER, exist_ok=True)

    if not os.path.exists(MANIFEST_PATH):
        try:
            with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
                json.dump({}, f, indent=2)
        except IOError as e:
            log_event(f"[ERROR] Failed to create quarantine manifest: {e}")
            return {}

    try:
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError) as e:
        log_event(f"[WARNING] Quarantine manifest corrupted/unreadable: {e}. Starting fresh.")
        return {}

def save_manifest(manifest: Dict[str, Any]) -> None:
    """
    Writes the updated quarantine manifest back to disk.

    Args:
        manifest (Dict[str, Any]): The updated metadata map.
    """
    if not os.path.exists(QUARANTINE_FOLDER):
        os.makedirs(QUARANTINE_FOLDER, exist_ok=True)

    try:
        with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
    except IOError as e:
        log_event(f"[ERROR] Failed to write quarantine manifest: {e}")

def quarantine_file(filepath: str, signature_label: str) -> bool:
    """
    Moves a flagged file into quarantine and renames it with a timestamp.

    This isolates the threat from execution and prevents name collisions
    with other quarantined files (e.g. if two scanned folders contain 'virus.txt').

    Args:
        filepath (str): The file path to quarantine.
        signature_label (str): The name/label of the matched malware database signature.

    Returns:
        bool: True if the file was successfully quarantined; False on error.
    """
    if not os.path.exists(filepath):
        log_event(f"[ERROR] Quarantine failed: '{filepath}' does not exist.")
        print(f"[ERROR] File not found: {filepath}")
        return False

    abs_path = os.path.abspath(filepath)
    filename = os.path.basename(abs_path)
    timestamp = get_timestamp_flat()
    
    # Generate timestamped filename to prevent naming collisions
    quarantined_name = f"{filename}.{timestamp}.quarantined"
    dest_path = os.path.join(QUARANTINE_FOLDER, quarantined_name)

    # Ensure quarantine folder exists
    if not os.path.exists(QUARANTINE_FOLDER):
        os.makedirs(QUARANTINE_FOLDER, exist_ok=True)

    try:
        # Relocate the file safely
        shutil.move(abs_path, dest_path)

        # Update manifest record
        manifest = load_manifest()
        manifest[quarantined_name] = {
            "original_path": abs_path,
            "signature_label": signature_label,
            "quarantined_at": get_timestamp()
        }
        save_manifest(manifest)

        log_event(f"[QUARANTINE] Moved '{abs_path}' to '{dest_path}' (Matched: '{signature_label}')")
        print(f"[SUCCESS] Quarantined: {filename} -> {quarantined_name}")
        return True

    except (IOError, shutil.Error) as e:
        log_event(f"[ERROR] Failed to quarantine file '{abs_path}': {e}")
        print(f"[ERROR] Quarantine error for '{filename}': {e}")
        return False

def restore_file(quarantined_name: str) -> bool:
    """
    Restores a quarantined file to its original location.

    This maps the filename-safe quarantined name back to its original location
    recorded in manifest.json, recreating any deleted directory paths as needed.

    Args:
        quarantined_name (str): The filename of the quarantined file (key in manifest.json).

    Returns:
        bool: True if restore was successful; False on error or if not found.
    """
    manifest = load_manifest()

    if quarantined_name not in manifest:
        print(f"[ERROR] Restoring failed. '{quarantined_name}' is not registered in the manifest.")
        return False

    metadata = manifest[quarantined_name]
    original_path = metadata["original_path"]
    quarantined_path = os.path.join(QUARANTINE_FOLDER, quarantined_name)

    if not os.path.exists(quarantined_path):
        print(f"[ERROR] File '{quarantined_name}' does not exist inside quarantine folder.")
        return False

    # Create destination directories if they were deleted during quarantine duration
    original_dir = os.path.dirname(original_path)
    if original_dir and not os.path.exists(original_dir):
        os.makedirs(original_dir, exist_ok=True)

    try:
        # Move it back to original destination
        shutil.move(quarantined_path, original_path)

        # Remove manifest record
        del manifest[quarantined_name]
        save_manifest(manifest)

        log_event(f"[RESTORE] Restored '{quarantined_name}' to '{original_path}'")
        print(f"[SUCCESS] Restored: {quarantined_name} -> {original_path}")
        return True

    except (IOError, shutil.Error) as e:
        log_event(f"[ERROR] Failed to restore file '{quarantined_name}': {e}")
        print(f"[ERROR] Restore error: {e}")
        return False

def delete_quarantined_file(quarantined_name: str) -> bool:
    """
    Permanently deletes a file from the quarantine folder and removes its record from the manifest.

    Args:
        quarantined_name (str): The filename of the quarantined file.

    Returns:
        bool: True if the file was successfully deleted; False on error or if not found.
    """
    manifest = load_manifest()

    if quarantined_name not in manifest:
        print(f"[ERROR] Deleting failed. '{quarantined_name}' is not registered in the manifest.")
        return False

    quarantined_path = os.path.join(QUARANTINE_FOLDER, quarantined_name)

    # Delete the file from disk if it exists
    if os.path.exists(quarantined_path):
        try:
            os.remove(quarantined_path)
        except Exception as e:
            log_event(f"[ERROR] Failed to permanently delete quarantined file '{quarantined_name}': {e}")
            print(f"[ERROR] Delete error: {e}")
            return False

    # Remove the manifest record
    try:
        del manifest[quarantined_name]
        save_manifest(manifest)
        log_event(f"[DELETE] Permanently deleted quarantined file '{quarantined_name}'")
        print(f"[SUCCESS] Permanently deleted: {quarantined_name}")
        return True
    except Exception as e:
        log_event(f"[ERROR] Failed to update manifest after deleting quarantined file '{quarantined_name}': {e}")
        print(f"[ERROR] Manifest update error: {e}")
        return False
