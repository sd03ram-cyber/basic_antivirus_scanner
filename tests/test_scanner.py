"""
Unit tests for the Basic Antivirus Scanner project.

Tests hashing correctness, signature detection logic, clean file results,
the file quarantine and restoration loop, and scanner tolerance of empty folders.
Uses a temporary folder context to avoid polluting user configuration.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

# Ensure the parent directory is available in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import local project modules to test
import config
from scanner import compute_file_hash, scan_folder
from signature_db import add_signature, load_signatures, validate_sha256, delete_signature
from quarantine import quarantine_file, restore_file, load_manifest, delete_quarantined_file

class TestAntivirusScanner(unittest.TestCase):
    """
    Test suite for verifying scanning, database matching, and quarantine components.
    """

    def setUp(self) -> None:
        """
        Prepares a temporary directory and overrides paths in config/quarantine modules
        so that unit test activities are entirely sandboxed.
        """
        self.temp_dir = tempfile.mkdtemp()

        # Cache original configuration paths
        self.original_scan_folder = config.SCAN_FOLDER
        self.original_quarantine_folder = config.QUARANTINE_FOLDER
        self.original_signature_db = config.SIGNATURE_DB_PATH
        self.original_log_file = config.LOG_FILE_PATH

        # Override configurations to target temporary sandboxed locations
        config.SCAN_FOLDER = os.path.join(self.temp_dir, "test_files")
        config.QUARANTINE_FOLDER = os.path.join(self.temp_dir, "quarantine")
        config.SIGNATURE_DB_PATH = os.path.join(self.temp_dir, "data", "signatures.json")
        config.LOG_FILE_PATH = os.path.join(self.temp_dir, "logs", "scan_log.txt")

        # Dynamically update imported paths in internal modules to follow temp config
        import quarantine
        self.original_quarantine_folder_var = quarantine.QUARANTINE_FOLDER
        self.original_manifest_path_var = quarantine.MANIFEST_PATH
        quarantine.QUARANTINE_FOLDER = config.QUARANTINE_FOLDER
        quarantine.MANIFEST_PATH = os.path.join(config.QUARANTINE_FOLDER, "manifest.json")

        import signature_db
        self.original_signature_db_path_var = signature_db.SIGNATURE_DB_PATH
        signature_db.SIGNATURE_DB_PATH = config.SIGNATURE_DB_PATH

        import logger
        self.original_log_file_path_var = logger.LOG_FILE_PATH
        logger.LOG_FILE_PATH = config.LOG_FILE_PATH

        # Create folders inside sandbox
        os.makedirs(config.SCAN_FOLDER, exist_ok=True)
        os.makedirs(config.QUARANTINE_FOLDER, exist_ok=True)
        os.makedirs(os.path.dirname(config.SIGNATURE_DB_PATH), exist_ok=True)
        os.makedirs(os.path.dirname(config.LOG_FILE_PATH), exist_ok=True)

        # Create basic signatures database outline
        with open(config.SIGNATURE_DB_PATH, "w", encoding="utf-8") as f:
            json.dump({"signatures": []}, f, indent=2)

    def tearDown(self) -> None:
        """
        Restores global configs to original path states and wipes the temp sandbox dir.
        """
        # Restore configuration properties
        config.SCAN_FOLDER = self.original_scan_folder
        config.QUARANTINE_FOLDER = self.original_quarantine_folder
        config.SIGNATURE_DB_PATH = self.original_signature_db
        config.LOG_FILE_PATH = self.original_log_file

        import quarantine
        quarantine.QUARANTINE_FOLDER = self.original_quarantine_folder_var
        quarantine.MANIFEST_PATH = self.original_manifest_path_var

        import signature_db
        signature_db.SIGNATURE_DB_PATH = self.original_signature_db_path_var

        import logger
        logger.LOG_FILE_PATH = self.original_log_file_path_var

        # Cleanup sandbox directory tree
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_compute_file_hash(self) -> None:
        """
        Verifies that compute_file_hash() returns the correct SHA-256 hex digest for a known input.
        """
        test_data = b"antivirus test string"
        # Calculated SHA-256 for 'antivirus test string'
        expected_hash = "3075159314b90f0b183d4cf8affbc7612fee10785f387185a7261b62bd84afca"

        temp_file_path = os.path.join(self.temp_dir, "hash_sample.txt")
        with open(temp_file_path, "wb") as f:
            f.write(test_data)

        computed_hash = compute_file_hash(temp_file_path)
        self.assertEqual(computed_hash, expected_hash)

    def test_scan_malicious_detected(self) -> None:
        """
        Verifies that a file whose hash is registered in the DB gets correctly flagged as malicious.
        """
        test_data = b"harmful simulation string"
        # Calculated SHA-256 hash
        threat_hash = "3a01bc496623233aadc77ceab3be0f40041fa35b7dd4b05561cb4b7f2630fbef"

        # Register threat fingerprint
        add_signature(threat_hash, "Test-Trojan-Sample")

        # Save simulated file into scanning territory
        threat_filepath = os.path.join(config.SCAN_FOLDER, "harmful_sample.txt")
        with open(threat_filepath, "wb") as f:
            f.write(test_data)

        results = scan_folder(config.SCAN_FOLDER)
        
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], "malicious")
        self.assertEqual(results[0]["label"], "Test-Trojan-Sample")
        self.assertEqual(results[0]["hash"], threat_hash)

    def test_scan_clean(self) -> None:
        """
        Verifies that files absent from the signature database report as clean.
        """
        safe_filepath = os.path.join(config.SCAN_FOLDER, "clean_sample.txt")
        with open(safe_filepath, "wb") as f:
            f.write(b"completely clean, safe user data")

        results = scan_folder(config.SCAN_FOLDER)
        
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], "clean")
        self.assertIsNone(results[0]["label"])

    def test_quarantine_flow(self) -> None:
        """
        Verifies that quarantine_file() moves the file, updates manifest records,
        and restore_file() successfully reverts the operation.
        """
        target_file = os.path.join(config.SCAN_FOLDER, "malware_sample.txt")
        with open(target_file, "wb") as f:
            f.write(b"threat content")

        self.assertTrue(os.path.exists(target_file))

        # Quarantine
        success = quarantine_file(target_file, "Test-Threat")
        self.assertTrue(success)

        # Source file should no longer exist in scan directory
        self.assertFalse(os.path.exists(target_file))

        # Must record metadata in manifest
        manifest = load_manifest()
        self.assertEqual(len(manifest), 1)
        
        quarantined_name = list(manifest.keys())[0]
        quarantined_dest = os.path.join(config.QUARANTINE_FOLDER, quarantined_name)
        self.assertTrue(os.path.exists(quarantined_dest))

        # Restore
        restored = restore_file(quarantined_name)
        self.assertTrue(restored)
        
        # Source file must be back in original place, quarantined file removed
        self.assertTrue(os.path.exists(target_file))
        self.assertFalse(os.path.exists(quarantined_dest))
        
        # Manifest clean
        self.assertEqual(len(load_manifest()), 0)

    def test_delete_signature(self) -> None:
        """
        Verifies that delete_signature removes a signature from the database.
        """
        threat_hash = "3a01bc496623233aadc77ceab3be0f40041fa35b7dd4b05561cb4b7f2630fbef"
        # Register signature
        self.assertTrue(add_signature(threat_hash, "Test-Trojan-Sample"))
        # Verify loaded
        sigs = load_signatures()
        self.assertIn(threat_hash, sigs)
        # Delete signature
        self.assertTrue(delete_signature(threat_hash))
        # Verify gone
        sigs = load_signatures()
        self.assertNotIn(threat_hash, sigs)

    def test_delete_quarantined_file(self) -> None:
        """
        Verifies that delete_quarantined_file deletes file and metadata permanently.
        """
        target_file = os.path.join(config.SCAN_FOLDER, "malware_sample_to_delete.txt")
        with open(target_file, "wb") as f:
            f.write(b"harmful bytes")

        self.assertTrue(os.path.exists(target_file))

        # Quarantine first
        self.assertTrue(quarantine_file(target_file, "Threat-To-Delete"))

        # Verify in manifest and quarantined folder
        manifest = load_manifest()
        self.assertEqual(len(manifest), 1)
        q_name = list(manifest.keys())[0]
        q_path = os.path.join(config.QUARANTINE_FOLDER, q_name)
        self.assertTrue(os.path.exists(q_path))

        # Delete permanently
        self.assertTrue(delete_quarantined_file(q_name))

        # Verify removed from disk and manifest
        self.assertFalse(os.path.exists(q_path))
        self.assertEqual(len(load_manifest()), 0)

    def test_scan_empty_folder(self) -> None:
        """
        Verifies scanning empty directory returns empty results list and handles it without raising exceptions.
        """
        results = scan_folder(config.SCAN_FOLDER)
        self.assertEqual(len(results), 0)

if __name__ == "__main__":
    unittest.main()
