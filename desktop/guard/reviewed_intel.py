"""Reviewed SHA-256 knowledge: local-first, explicit, non-authoritative.

No file bytes, filenames/paths, user IDs, process IDs, command lines or free
text enter contribution packets. Even an engine-backed claim is unverified
by a recipient; no contribution is allowed to authorize quarantine or purge.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import sqlite3
import uuid
from pathlib import Path
from . import core, intel

SCHEMA = 1
PRODUCT = "ThreatIntercept Guard"
VERDICTS = frozenset(("malicious", "false_positive", "revoked"))
EVIDENCE = frozenset(("user_review", "trusted_hash_match", "engine_detection",
                      "multiple_reported_matches", "process_observation"))
CORROBORATED_CLAIMS = frozenset(("trusted_hash_match", "engine_detection",
                                  "multiple_reported_matches"))
FIELDS = frozenset(("sha256", "verdict", "evidence", "confidence",
                     "reviewed_at", "record_id", "revision"))
PACKET_FIELDS = frozenset(("schema", "product", "records"))
FIELD_ORDER = ("sha256", "verdict", "evidence", "confidence",
               "reviewed_at", "record_id", "revision")
MAX_PACKET = 24 * 1024
MAX_PACKET_RECORDS = 25
MAX_DISPLAY_ROWS = 1000
MAX_LOCAL = 20_000
MAX_IMPORTED = 50_000
MAX_HISTORY = 100_000
MAX_REVISION = 2_147_483_647
UTC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_TABLES = frozenset(("reviewed_local", "reviewed_events", "reviewed_imports", "reviewed_generation"))

def utc_now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def digest_value(value):
    if not isinstance(value, str) or not intel.HASH.fullmatch(value):
        raise ValueError("Enter exactly one SHA-256 digest (64 hexadecimal characters)")
    value = value.lower()
    if value == core.EICAR_SHA:
        raise ValueError("The harmless EICAR test must not be reported as a threat")
    return value

def _enum(value, permitted, label):
    if not isinstance(value, str) or value not in permitted:
        raise ValueError("Invalid " + label)
    return value

def _confidence(evidence):
    # This is a claimed evidence class, not an engine assertion or trust score.
    return "corroboration_claimed" if evidence in CORROBORATED_CLAIMS else "user_reported"

def _uuid(value):
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("Invalid contribution ID")
    try:
        uid = uuid.UUID(value)
    except ValueError:
        raise ValueError("Invalid contribution ID") from None
    if str(uid) != value or uid.version != 4 or uid.variant != uuid.RFC_4122:
        raise ValueError("Contribution ID must be canonical UUIDv4")
    return value

def validate_record(record):
    if not isinstance(record, dict) or set(record) != FIELDS:
        raise ValueError("Unexpected contribution fields; only sanitized SHA-256 review data is allowed")
    digest = digest_value(record["sha256"])
    if digest != record["sha256"]:
        raise ValueError("Packet digests must use lowercase hexadecimal")
    verdict = _enum(record["verdict"], VERDICTS, "review verdict")
    evidence = _enum(record["evidence"], EVIDENCE, "evidence category")
    if record["confidence"] != _confidence(evidence):
        raise ValueError("Confidence does not match the claimed evidence category")
    stamp = record["reviewed_at"]
    if not isinstance(stamp, str) or not UTC_TIME.fullmatch(stamp):
        raise ValueError("Review time must be UTC YYYY-MM-DDTHH:MM:SSZ")
    try:
        dt.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("Invalid review time") from None
    revision = record["revision"]
    if type(revision) is not int or not 1 <= revision <= MAX_REVISION:
        raise ValueError("Invalid contribution revision")
    _uuid(record["record_id"])
    # Enforce exact field order and return an independent record.
    return {key: record[key] for key in FIELD_ORDER}

def _reject_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate JSON field")
        out[key] = value
    return out

def parse_packet(data):
    """Strict bounded JSON input; nothing in this parser is trusted evidence."""
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_PACKET:
        raise ValueError("Contribution packet must be a nonempty JSON file under 24 KiB")
    try:
        obj = json.loads(data.decode("utf-8", "strict"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeError, RecursionError, ValueError):
        raise ValueError("Invalid or ambiguous contribution JSON") from None
    if (not isinstance(obj, dict) or set(obj) != PACKET_FIELDS or
            type(obj["schema"]) is not int or obj["schema"] != SCHEMA or
            obj["product"] != PRODUCT or not isinstance(obj["records"], list) or
            not 1 <= len(obj["records"]) <= MAX_PACKET_RECORDS):
        raise ValueError("Unsupported contribution packet schema or size")
    records, seen = [], set()
    for raw in obj["records"]:
        record = validate_record(raw)
        if record["record_id"] in seen:
            raise ValueError("Duplicate contribution ID in packet")
        seen.add(record["record_id"])
        records.append(record)
    return records

def _table_present(db, table):
    return db is not None and table in _TABLES and bool(db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone())

def _ensure_tables(db):
    columns = ("sha256 TEXT NOT NULL, verdict TEXT NOT NULL, evidence TEXT NOT NULL,"
               " confidence TEXT NOT NULL, reviewed_at TEXT NOT NULL,"
               " record_id TEXT NOT NULL, revision INTEGER NOT NULL")
    db.execute("CREATE TABLE IF NOT EXISTS reviewed_local (" + columns +
               ", PRIMARY KEY(sha256), UNIQUE(record_id))")
    db.execute("CREATE TABLE IF NOT EXISTS reviewed_events (" + columns +
               ", PRIMARY KEY(record_id, revision))")
    db.execute("CREATE TABLE IF NOT EXISTS reviewed_imports (" + columns +
               ", PRIMARY KEY(record_id))")
    db.execute("CREATE INDEX IF NOT EXISTS reviewed_imports_digest ON reviewed_imports(sha256,verdict)")
    db.execute("CREATE TABLE IF NOT EXISTS reviewed_generation (generation INTEGER NOT NULL PRIMARY KEY CHECK(generation>=0))")
    # Row is initialized inside the write transaction, then atomically incremented.
    db.execute("INSERT INTO reviewed_generation SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM reviewed_generation)")

def _row(row):
    return validate_record(dict(zip(FIELD_ORDER, row))) if row else None

def _get(db, table, column, value):
    assert table in ("reviewed_local", "reviewed_imports") and column in ("sha256", "record_id")
    if not _table_present(db, table):
        return None
    return _row(db.execute("SELECT " + ",".join(FIELD_ORDER) + " FROM " + table +
                           " WHERE " + column + "=?", (value,)).fetchone())

def _values(record):
    return tuple(record[key] for key in FIELD_ORDER)

def _bump(db):
    db.execute("UPDATE reviewed_generation SET generation=generation+1")

@contextlib.contextmanager
def _write():
    # One atomic transaction with the existing private local indicator DB. All
    # callers use explicit consent; sqlite handles GUI/worker coordination.
    with contextlib.closing(intel.connect(True)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_tables(db)
        yield db

def generation(db):
    if not _table_present(db, "reviewed_generation"):
        return 0
    row = db.execute("SELECT generation FROM reviewed_generation").fetchone()
    return row[0] if row and type(row[0]) is int and row[0] >= 0 else 0

def lookup(sha256):
    """Return the user's own latest review or None. Never a trust decision."""
    digest = digest_value(sha256)
    with intel.snapshot() as db:
        return _get(db, "reviewed_local", "sha256", digest)

def review_digest(sha256, verdict="malicious", evidence="user_review", *, confirmed=False):
    """Record a user-approved classification about an exact SHA-256 digest.

    No spontaneous learning or file movement. Duplicate reviews do not create
    a new record/version. Revocation needs a prior local review; retained
    revisions are auditable and exportable as the latest sanitized snapshot.
    """
    if confirmed is not True:
        raise ValueError("Explicit user review confirmation required")
    digest = digest_value(sha256)
    verdict = _enum(verdict, VERDICTS, "review verdict")
    evidence = _enum(evidence, EVIDENCE, "evidence category")
    with _write() as db:
        old = _get(db, "reviewed_local", "sha256", digest)
        if not old and verdict == "revoked":
            raise ValueError("No previous local review to revoke")
        if old and old["verdict"] == verdict and old["evidence"] == evidence:
            return old
        if not old and db.execute("SELECT count(*) FROM reviewed_local").fetchone()[0] >= MAX_LOCAL:
            raise ValueError("Local review capacity reached")
        if db.execute("SELECT count(*) FROM reviewed_events").fetchone()[0] >= MAX_HISTORY:
            raise ValueError("Review history capacity reached")
        revision = old["revision"] + 1 if old else 1
        record = validate_record(dict(sha256=digest, verdict=verdict,
                   evidence=evidence, confidence=_confidence(evidence), reviewed_at=utc_now(),
                   record_id=old["record_id"] if old else str(uuid.uuid4()), revision=revision))
        db.execute("INSERT INTO reviewed_events VALUES (?,?,?,?,?,?,?)", _values(record))
        db.execute("INSERT OR REPLACE INTO reviewed_local VALUES (?,?,?,?,?,?,?)", _values(record))
        _bump(db)
        return record

def list_reviews(limit=1000, imported=False):
    if type(limit) is not int or not 1 <= limit <= MAX_DISPLAY_ROWS:
        raise ValueError("Review list limit is 1–1000")
    table = "reviewed_imports" if imported else "reviewed_local"
    with intel.snapshot() as db:
        if not _table_present(db, table):
            return []
        return [_row(row) for row in db.execute(
            "SELECT " + ",".join(FIELD_ORDER) + " FROM " + table +
            " ORDER BY reviewed_at DESC,record_id LIMIT ?", (limit,))]

def counts():
    with intel.snapshot() as db:
        return {key: db.execute("SELECT count(*) FROM " + table).fetchone()[0]
                     if _table_present(db, table) else 0
                for key, table in (("local", "reviewed_local"),
                                   ("imported", "reviewed_imports"),
                                   ("history", "reviewed_events"))}

def _make_packet(digests):
    if not isinstance(digests, (list, tuple)) or not 1 <= len(digests) <= MAX_PACKET_RECORDS:
        raise ValueError("Select 1–25 locally reviewed digests")
    digests = [digest_value(x) for x in digests]
    if len(set(digests)) != len(digests):
        raise ValueError("Duplicate digest selected")
    with intel.snapshot() as db:
        records = [_get(db, "reviewed_local", "sha256", digest) for digest in digests]
    if any(record is None for record in records):
        raise ValueError("Only your own reviewed records can be exported")
    payload = json.dumps(dict(schema=SCHEMA, product=PRODUCT, records=records),
                         indent=2, ensure_ascii=True).encode("utf-8") + b"\n"
    parse_packet(payload)  # Ensure the exact exported bytes meet receiver policy.
    return payload

def make_packet(digests, *, confirmed=False):
    if confirmed is not True:
        raise ValueError("Explicit contribution export consent required")
    return _make_packet(digests)

def export_packet(path, digests, *, confirmed=False):
    """Write a new local file only; no network request or automatic submission."""
    data = make_packet(digests, confirmed=confirmed)
    p = core.abs_path(path)
    # A user-selected destination, never overwrite even an existing link.
    with core.pin_parents(p) as parent:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(p.name, flags, 0o600, dir_fd=parent) if parent is not None else os.open(p, flags, 0o600)
        # On write failure never remove a pathname: it may have changed.
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
    return p

def read_packet_file(path):
    f, st = core.regular_open(Path(path))
    with f:
        if st.st_size > MAX_PACKET:
            raise ValueError("Contribution packet exceeds 24 KiB")
        data = f.read(MAX_PACKET + 1)
        if len(data) != st.st_size or core.identity(os.fstat(f.fileno())) != core.identity(st):
            raise ValueError("Contribution packet changed while reading")
    return data

def import_packet(data, *, confirmed=False):
    """Import unsigned user/remote assertions only, never trusted rules.

    Dedup by record_id/revision, allow skipped revisions (latest snapshots),
    refuse a conflicting reused ID or same revision with changed fields, keep
    revocations. Lower revisions cannot resurrect a revoked imported claim.
    """
    if confirmed is not True:
        raise ValueError("Explicit contribution import consent required")
    records = parse_packet(data)
    updated = duplicates = stale = 0
    with _write() as db:
        available = MAX_IMPORTED - db.execute("SELECT count(*) FROM reviewed_imports").fetchone()[0]
        for record in records:
            rid = record["record_id"]
            local = _get(db, "reviewed_local", "record_id", rid)
            if local:
                if local["sha256"] != record["sha256"]:
                    raise ValueError("Contribution ID conflicts with your local reviewed digest")
                # A remote file cannot overwrite a local review, even if it
                # claims a greater revision; only a previously exact revision
                # is a harmless re-import of your own exported history.
                historical = _row(db.execute("SELECT " + ",".join(FIELD_ORDER) +
                    " FROM reviewed_events WHERE record_id=? AND revision=?",
                    (rid, record["revision"])).fetchone())
                if historical != record:
                    raise ValueError("Contribution conflicts with your local reviewed history")
                duplicates += 1
                continue
            old = _get(db, "reviewed_imports", "record_id", rid)
            if old:
                if old["sha256"] != record["sha256"]:
                    raise ValueError("Contribution ID reused for a different digest")
                if record["revision"] < old["revision"]:
                    stale += 1
                    continue
                if record["revision"] == old["revision"]:
                    if record != old:
                        raise ValueError("Conflicting data for the same contribution revision")
                    duplicates += 1
                    continue
            else:
                if available <= 0:
                    raise ValueError("Imported review capacity reached")
                available -= 1
            db.execute("INSERT OR REPLACE INTO reviewed_imports VALUES (?,?,?,?,?,?,?)", _values(record))
            updated += 1
        if updated:
            _bump(db)
    return {"updated": updated, "duplicates": duplicates, "stale": stale}

def advisories(db, digest):
    """Return bounded (advisory text, requires_review) pairs for a scan snapshot.

    Prefix deliberately does not trigger core.review_candidate: a new local
    review or an imported community claim alone cannot authorize an automated
    quarantine, even if opt-in isolation of other review indicators is on.
    """
    if db is None or digest == core.EICAR_SHA:
        return []
    try:
        return _advisories(db, digest)
    except (ValueError, sqlite3.Error):
        # A damaged/RW-edited local review table must not erase a real engine
        # detection. Emit a distinct coverage warning; no remediation authority.
        return [("Reviewed intelligence advisory: review data is unavailable or invalid; inspect the local database.", True)]

def _advisories(db, digest):
    out = []
    local = _get(db, "reviewed_local", "sha256", digest)
    if local and local["verdict"] == "malicious":
        out.append(("Reviewed intelligence advisory: you previously reported this exact SHA-256 as malicious"
                    " (" + local["evidence"].replace("_", " ") +
                    "). This is not a confirmed engine detection or an isolation rule.", True))
    elif local and local["verdict"] == "false_positive":
        out.append(("Advisory: your previous false-positive review is context only; it does not override other evidence.", False))
    if _table_present(db, "reviewed_imports"):
        n = db.execute("SELECT count(*) FROM reviewed_imports WHERE sha256=? AND verdict='malicious'",
                       (digest,)).fetchone()[0]
        if n:
            out.append((f"Reviewed intelligence advisory: {n} active imported claim(s) report this SHA-256 as malicious."
                        " Claims are not independently authenticated and may duplicate one another. Review only.", True))
    return out
