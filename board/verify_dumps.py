"""Compare two offline full-chip SPI NOR acquisitions of one board."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys


def inspect_dump(path):
    if not path.is_file():
        raise ValueError(f"{path} must be a regular dump file")
    digest = hashlib.sha256()
    length = 0
    fill = None
    uniform = True
    with path.open("rb") as stream:
        initial = os.fstat(stream.fileno())
        if not stat.S_ISREG(initial.st_mode):
            raise ValueError(f"{path} must be a regular dump file")
        while chunk := stream.read(64 * 1024):
            digest.update(chunk)
            length += len(chunk)
            if fill is None:
                fill = chunk[0]
            uniform = uniform and chunk.count(fill) == len(chunk)
        final = os.fstat(stream.fileno())
    if length != initial.st_size or final.st_mtime_ns != initial.st_mtime_ns:
        raise ValueError(f"{path} changed during verification")
    return (
        {"file": str(path), "bytes": length, "sha256": digest.hexdigest()},
        initial,
        uniform,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument(
        "--capacity", type=int, required=True, metavar="BYTES",
        help="full chip capacity in bytes confirmed from the device",
    )
    args = parser.parse_args()
    if args.capacity <= 0:
        parser.error("--capacity must be positive")
    try:
        first, first_stat, first_uniform = inspect_dump(args.first)
        second, second_stat, second_uniform = inspect_dump(args.second)
    except (OSError, ValueError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")

    errors = []
    if os.path.samestat(first_stat, second_stat):
        errors.append("Both paths refer to the same file")
    if first["bytes"] != args.capacity or second["bytes"] != args.capacity:
        errors.append("A dump length differs from the confirmed chip capacity")
    if first_uniform or second_uniform:
        errors.append("A dump is empty or contains a single repeated byte")
    if first["sha256"] != second["sha256"]:
        errors.append("SHA-256 digests differ")
    print(json.dumps({
        "capacity_bytes": args.capacity,
        "reads": [first, second],
        "verified": not errors,
        "errors": errors,
    }, indent=2))
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
