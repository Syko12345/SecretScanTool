from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path
from typing import Any

# scrypt parameters (~16 MiB memory per hash). Stored alongside each record so
# they can be raised later without invalidating existing enrollments.
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_BYTES = 16
_ALGORITHM = "scrypt"
_LEGACY_ALGORITHM = "sha256"

# Used to keep the work done for unknown accounts comparable to known ones,
# so response timing does not reveal which accounts are enrolled.
_DUMMY_SALT = b"\x00" * _SALT_BYTES


def _normalize_scan(scan_data: str) -> str:
    return " ".join(scan_data.strip().lower().split())


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _scrypt(normalized: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        normalized.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=128 * r * n * 2,
        dklen=32,
    )


def create_scan_signature(scan_data: str) -> str:
    """Return the legacy unsalted SHA-256 signature of a scan.

    Kept for backwards compatibility with databases written by earlier
    versions. New enrollments use salted scrypt records instead.
    """
    normalized = _normalize_scan(scan_data)
    if not normalized:
        raise ValueError("Scan data cannot be empty")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _create_record(scan_data: str) -> dict[str, Any]:
    normalized = _normalize_scan(scan_data)
    if not normalized:
        raise ValueError("Scan data cannot be empty")
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = _scrypt(normalized, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    return {
        "algorithm": _ALGORITHM,
        "n": _SCRYPT_N,
        "r": _SCRYPT_R,
        "p": _SCRYPT_P,
        "salt": _b64encode(salt),
        "hash": _b64encode(digest),
    }


def _record_matches(record: Any, normalized: str) -> bool:
    if isinstance(record, str):
        # Legacy format: bare unsalted SHA-256 hex digest.
        attempted = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return hmac.compare_digest(record, attempted)

    if not isinstance(record, dict) or record.get("algorithm") != _ALGORITHM:
        raise ValueError("Unsupported owner scan record")

    try:
        n, r, p = int(record["n"]), int(record["r"]), int(record["p"])
        salt = _b64decode(record["salt"])
        expected = _b64decode(record["hash"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Malformed owner scan record") from error

    attempted = _scrypt(normalized, salt, n, r, p)
    return hmac.compare_digest(expected, attempted)


def _load_database(database_path: str | Path) -> dict[str, Any]:
    db_path = Path(database_path)
    if not db_path.exists():
        return {}
    with db_path.open("r", encoding="utf-8") as file:
        try:
            data = json.load(file)
        except json.JSONDecodeError as error:
            raise ValueError(f"Database is not valid JSON: {db_path}") from error
    if not isinstance(data, dict):
        raise ValueError("Database must be a JSON object")
    return {str(account): record for account, record in data.items()}


def _save_database(database_path: str | Path, database: dict[str, Any]) -> None:
    """Write the database atomically, readable only by the current user."""
    db_path = Path(database_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{db_path.name}.", dir=db_path.parent)
    try:
        # mkstemp creates the file with mode 0600.
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(database, file, indent=2)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp_name, db_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def enroll_owner_scan(
    account_id: str,
    scan_data: str,
    database_path: str | Path,
    *,
    replace: bool = False,
) -> None:
    """Enroll an owner scan for an account.

    Refuses to overwrite an existing enrollment unless ``replace`` is True,
    so an account owner cannot be silently swapped out.
    """
    normalized_account = account_id.strip()
    if not normalized_account:
        raise ValueError("Account ID cannot be empty")

    record = _create_record(scan_data)
    database = _load_database(database_path)
    if normalized_account in database and not replace:
        raise ValueError(
            f"Account '{normalized_account}' is already enrolled; pass replace=True to overwrite"
        )
    database[normalized_account] = record
    _save_database(database_path, database)


def verify_owner_scan(account_id: str, attempted_scan_data: str, database_path: str | Path) -> bool:
    normalized_account = account_id.strip()
    normalized_scan = _normalize_scan(attempted_scan_data)
    if not normalized_account or not normalized_scan:
        return False

    database = _load_database(database_path)
    record = database.get(normalized_account)
    if record is None:
        # Spend comparable work so unknown accounts are not distinguishable by timing.
        _scrypt(normalized_scan, _DUMMY_SALT, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
        return False

    if not _record_matches(record, normalized_scan):
        return False

    if isinstance(record, str):
        # Transparently upgrade legacy unsalted signatures on successful login.
        database[normalized_account] = _create_record(attempted_scan_data)
        _save_database(database_path, database)

    return True


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify whether a login scan matches the enrolled account owner."
    )
    parser.add_argument(
        "--database",
        default="owner_scans.json",
        help="Path to the owner scan signature database (default: owner_scans.json)",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_help = (
        "Scan input. Omit (or pass '-') to read it from stdin, which keeps it "
        "out of shell history and process listings."
    )

    enroll_parser = subparsers.add_parser("enroll", help="Enroll an account owner's scan")
    enroll_parser.add_argument("account_id", help="Account identifier")
    enroll_parser.add_argument("scan_data", nargs="?", default="-", help=scan_help)
    enroll_parser.add_argument(
        "--replace",
        action="store_true",
        help="Overwrite an existing enrollment for this account",
    )

    login_parser = subparsers.add_parser("login", help="Verify login scan against the account owner")
    login_parser.add_argument("account_id", help="Account identifier")
    login_parser.add_argument("scan_data", nargs="?", default="-", help=scan_help)

    return parser


def _read_scan(value: str) -> str:
    if value != "-":
        return value
    if sys.stdin.isatty():
        import getpass

        return getpass.getpass("Scan data: ")
    return sys.stdin.read()


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        scan_data = _read_scan(args.scan_data)

        if args.command == "enroll":
            enroll_owner_scan(args.account_id, scan_data, args.database, replace=args.replace)
            print(f"Owner scan enrolled for account '{args.account_id.strip()}'.")
            return 0

        if verify_owner_scan(args.account_id, scan_data, args.database):
            print("Access granted.")
            return 0
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    print("Access denied: account owner scan mismatch.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
