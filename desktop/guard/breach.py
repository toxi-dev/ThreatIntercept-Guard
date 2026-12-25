"""Opt-in local-first password exposure checks via HIBP's official range API.

No password storage, full hash upload, account inference, telemetry or history.
SHA-1 is used solely for HIBP's interoperability identifier, not authentication.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import re
import ssl
import threading
import time

HOST = "api.pwnedpasswords.com"
ACCOUNT_CHECK_URL = "https://haveibeenpwned.com/"
DOCS_URL = "https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange"
MAX_RESPONSE = 256 * 1024
MAX_PASSWORD_BYTES = 4096
TIMEOUT = 8.0
RESPONSE_DEADLINE = 20.0
MIN_INTERVAL = 3.0
PREFIX = re.compile(r"[0-9A-F]{5}")
SUFFIX = re.compile(r"[0-9A-F]{35}")
ROW = re.compile(rb"([0-9A-Fa-f]{35}):([0-9]{1,16})")


class BreachError(Exception):
    """Public, deliberately generic error with no request or input data."""


def password_parts(password: str):
    """Return local lookup parts without normalizing/trimming the password."""
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_BYTES:
        raise BreachError("Enter a nonempty password of up to 4096 UTF-8 bytes.")
    try:
        # A bytearray can be cleared immediately after hashing. Python/Tk strings
        # are immutable; the caller clears the entry and drops its reference.
        data = bytearray(password, "utf-8")
    except UnicodeError:
        raise BreachError("Password text could not be encoded.") from None
    try:
        if len(data) > MAX_PASSWORD_BYTES:
            raise BreachError("Enter a password of up to 4096 UTF-8 bytes.")
        digest = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
        return digest[:5], digest[5:]
    finally:
        data[:] = b"\0" * len(data)


def parse_range(body: bytes, suffix: str, minimum_rows: int = 1) -> int:
    """Validate the entire bounded response before reporting a local match."""
    if not isinstance(suffix,str) or not SUFFIX.fullmatch(suffix) or not 1 <= len(body) <= MAX_RESPONSE:
        raise BreachError("Invalid breach-service response. No result established.")
    lines = body.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    if not minimum_rows <= len(lines) <= 8192:
        raise BreachError("Invalid breach-service response. No result established.")
    target = suffix.encode("ascii")
    seen = set()
    matched = 0
    for line in lines:
        if line.endswith(b"\r"):
            line = line[:-1]
        row = ROW.fullmatch(line)
        if row is None:
            raise BreachError("Invalid breach-service response. No result established.")
        remote, count_text = row.groups()
        remote = remote.upper()
        if remote in seen:
            raise BreachError("Ambiguous breach-service response. No result established.")
        seen.add(remote)
        count = int(count_text)
        # A count of zero is a random padding record, not an exposure.
        if hmac.compare_digest(remote, target):
            matched = count
    return matched


class RangeClient:
    """One explicit, rate-limited HTTPS GET. No redirects, retries or proxies."""
    def __init__(self, connection_factory=http.client.HTTPSConnection):
        self._factory = connection_factory
        self._lock = threading.Lock()
        self._busy = False
        self._next_request = 0.0

    def lookup(self, prefix: str, suffix: str) -> int:
        if not isinstance(prefix, str) or not PREFIX.fullmatch(prefix) or not isinstance(suffix, str) or not SUFFIX.fullmatch(suffix):
            raise BreachError("Invalid local lookup.")
        with self._lock:
            now = time.monotonic()
            if self._busy:
                raise BreachError("A password check is already running.")
            if now < self._next_request:
                raise BreachError("Please wait before checking another password.")
            self._busy = True
        wait = MIN_INTERVAL
        conn = None
        try:
            # Hard-coded canonical endpoint; no user-controlled host, query,
            # header, redirects, authorization, proxy or fallback transport.
            conn = self._factory(HOST, port=443, timeout=TIMEOUT,
                                 context=ssl.create_default_context())
            conn.request("GET", "/range/" + prefix, headers={
                "User-Agent": "ThreatIntercept-Guard",
                "Add-Padding": "true",
                "Accept": "text/plain",
                "Accept-Encoding": "identity",
            })
            response = conn.getresponse()
            if response.status == 429:
                retry = response.getheader("Retry-After") or ""
                if retry.isascii() and retry.isdigit() and len(retry) <= 8:
                    wait = max(60.0, min(3600.0, float(retry)))
                else:
                    wait = 60.0
                raise BreachError("Breach service is rate limiting checks. Try again later.")
            if response.status != 200:  # Includes redirects; never follow.
                raise BreachError("Breach service unavailable. No result established.")
            content_type = (response.getheader("Content-Type") or "").split(";",1)[0].strip().lower()
            encoding = (response.getheader("Content-Encoding") or "identity").strip().lower()
            if content_type != "text/plain" or encoding != "identity":
                raise BreachError("Invalid breach-service response. No result established.")
            length = response.getheader("Content-Length")
            if length is not None and (not length.isascii() or not length.isdigit() or len(length)>8 or not 1<=int(length)<=MAX_RESPONSE):
                raise BreachError("Invalid breach-service response size. No result established.")
            stop = time.monotonic() + RESPONSE_DEADLINE
            data = bytearray()
            while True:
                if time.monotonic() > stop:
                    raise BreachError("Password check timed out. No result established.")
                block = response.read1(min(16384, MAX_RESPONSE + 1 - len(data)))
                if not block:
                    break
                data.extend(block)
                if len(data) > MAX_RESPONSE:
                    raise BreachError("Invalid breach-service response size. No result established.")
            if length is not None and int(length)!=len(data):
                raise BreachError("Incomplete breach-service response. No result established.")
            return parse_range(bytes(data), suffix, minimum_rows=800)
        except BreachError:
            raise
        except (OSError, ValueError, http.client.HTTPException):
            # Do not expose error URLs, HTTP response data or hash prefixes/suffixes.
            raise BreachError("Password check unavailable. Check your connection and try again.") from None
        finally:
            if conn is not None:
                try: conn.close()
                except OSError: pass
            with self._lock:
                self._next_request = time.monotonic() + wait
                self._busy = False


CLIENT = RangeClient()


def result_text(count: int) -> str:
    if count > 0:
        return (f"EXPOSED · This password appears {count:,} time(s) in the breach corpus. "
                "Change it anywhere you used it, choose a unique password and enable MFA. "
                "This does not prove that your specific account was compromised.")
    return ("NO MATCH FOUND · Not identified in the provider's current breach corpus. "
            "This is not proof the password is safe or that your account has never been compromised.")
