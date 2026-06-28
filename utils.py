"""
Helper functions for formatting data and handling timestamps.

These reusable utilities help keep core modules clean, dry, and focused on their primary
responsibilities rather than duplicate formatting operations.
"""

from datetime import datetime

def format_file_size(byte_count: int) -> str:
    """
    Converts a file size in bytes to a human-readable string format (e.g. KB, MB).

    Args:
        byte_count (int): The size of the file in bytes.

    Returns:
        str: A formatted string representing the size (e.g., "1.25 KB", "512 Bytes").
    """
    if byte_count < 0:
        return "0 Bytes"

    # Iterate through units, dividing by 1024 each step
    for unit in ['Bytes', 'KB', 'MB', 'GB']:
        if byte_count < 1024.0:
            if unit == 'Bytes':
                return f"{int(byte_count)} Bytes"
            return f"{byte_count:.2f} {unit}"
        byte_count /= 1024.0
    return f"{byte_count:.2f} TB"

def get_timestamp() -> str:
    """
    Generates a standard human-readable timestamp for logging scan events.

    Returns:
        str: Current local time in 'YYYY-MM-DD HH:MM:SS' format.
    """
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def get_timestamp_flat() -> str:
    """
    Generates a flat, filename-safe timestamp.
    Used to append to quarantined filenames to prevent name collisions in the quarantine directory.

    Returns:
        str: Current local time in 'YYYYMMDD_HHMMSS' format.
    """
    return datetime.now().strftime("%Y%m%d_%H%M%S")
