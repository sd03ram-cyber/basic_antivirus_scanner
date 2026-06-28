"""
Configuration settings for the Basic Antivirus Scanner.

This module stores directory paths, database locations, and cryptographic settings
in one central place. Using dynamic absolute paths constructed from the file's location
allows the scanner to run reliably regardless of which directory the command is run from.
"""

import os

# Base directory of the antivirus scanner project
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Target directory to scan for potentially malicious files
SCAN_FOLDER = os.path.join(BASE_DIR, "test_files")

# Directory where flagged files are safely moved and isolated
QUARANTINE_FOLDER = os.path.join(BASE_DIR, "quarantine")

# File path to the database containing known malware signatures
SIGNATURE_DB_PATH = os.path.join(BASE_DIR, "data", "signatures.json")

# File path where the history of scans and antivirus events are logged
LOG_FILE_PATH = os.path.join(BASE_DIR, "logs", "scan_log.txt")

# Cryptographic hash algorithm used to fingerprint files.
#
# WHY SHA-256 instead of MD5 or SHA-1?
# MD5 (128-bit) and SHA-1 (160-bit) are cryptographically vulnerable and considered deprecated
# because they suffer from "collisions" (two different files producing the same hash value).
# In antivirus software, a collision could lead to:
#   1. False Positives: A clean system file gets flagged and quarantined because its hash
#      matches a malware signature.
#   2. False Negatives: An attacker crafts malware that hashes to the same fingerprint
#      as a trusted system file, bypassing detection.
# SHA-256 offers 256 bits of security, making collision attacks computationally infeasible today.
HASH_ALGORITHM = "sha256"
