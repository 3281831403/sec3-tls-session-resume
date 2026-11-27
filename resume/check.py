"""Session ticket parsing and resumption checks.

The public functions in this module operate on plain dictionaries so that the
session layer can stay independent of any particular wire format.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _as_ticket(raw: Any) -> dict:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    if not isinstance(raw, str):
        raise ValueError("ticket must be a mapping or an encoded object")
    decoded = json.loads(raw)
    if not isinstance(decoded, dict):
        raise ValueError("ticket must decode to an object")
    return decoded


def _identity_digest(cert: Any) -> str:
    if not isinstance(cert, dict):
        return ""
    fingerprint = cert.get("fingerprint")
    if not isinstance(fingerprint, str) or not fingerprint:
        return ""
    return hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()


def parse_ticket(raw: Any) -> dict:
    """Parse an encoded session ticket into a mapping."""
    ticket = _as_ticket(raw)
    for field in ("ticket_id", "key_id", "identity_digest", "cipher_suite"):
        if field in ticket and ticket[field] is not None:
            ticket[field] = str(ticket[field])
    for field in ("issued_at", "expires_at", "strength"):
        if field in ticket and isinstance(ticket[field], str):
            try:
                ticket[field] = int(ticket[field])
            except ValueError:
                pass
    return ticket


def check_ticket_times(ticket: dict, now: int, policy: dict) -> bool:
    """Return whether a ticket is inside its validity interval."""
    if not isinstance(ticket, dict) or not _is_number(now):
        return False

    issued_at = ticket.get("issued_at")
    expires_at = ticket.get("expires_at")
    if not _is_number(issued_at) or not _is_number(expires_at):
        return False
    if expires_at < issued_at:
        return False

    skew = policy.get("clock_skew", 0) if isinstance(policy, dict) else 0
    if not _is_number(skew) or skew < 0:
        skew = 0
    max_age = policy.get("max_ticket_age") if isinstance(policy, dict) else None
    if max_age is not None and (not _is_number(max_age) or max_age < 0):
        return False

    if now < issued_at - skew:
        return False
    if now > expires_at + skew:
        return False
    if max_age is not None and now - issued_at > max_age + skew:
        return False
    return True


def check_ticket_key(ticket: dict, server_key_id: str) -> bool:
    """Return whether a ticket is bound to the presented server key."""
    if not isinstance(ticket, dict):
        return False

    key_id = ticket.get("key_id")
    if not isinstance(key_id, str) or not key_id.strip():
        return False
    if not isinstance(server_key_id, str) or not server_key_id.strip():
        return False

    # Exact binding only: a ticket minted under one server key must never be
    # accepted under a rotated or neighbouring key, even within the same family.
    return hmac.compare_digest(key_id, server_key_id)


def check_identity(ticket: dict, cert: Any) -> bool:
    """Return whether the ticket identity digest matches the certificate."""
    if not isinstance(ticket, dict):
        return False

    expected = ticket.get("identity_digest")
    if not isinstance(expected, str) or not expected:
        return False

    actual = _identity_digest(cert)
    if not actual:
        return False
    # Full digest comparison: a different or revoked client certificate yields
    # a different fingerprint and must fail resumption.
    return hmac.compare_digest(expected, actual)


def check_strength(ticket: dict, policy: dict) -> bool:
    """Return whether resumption parameters meet the configured policy."""
    if not isinstance(ticket, dict):
        return False

    policy = policy if isinstance(policy, dict) else {}
    allowed_suites = policy.get("allowed_suites", ())
    suite = ticket.get("cipher_suite")
    if suite not in allowed_suites:
        return False

    min_strength = policy.get("min_strength")
    if min_strength is not None:
        if not _is_number(min_strength) or min_strength < 0:
            return False
        strength = ticket.get("strength")
        if not _is_number(strength) or strength < min_strength:
            return False
    return True


def resume(
    ticket: dict,
    cert: Any,
    server_key_id: str,
    now: int,
    policy: dict,
) -> dict:
    """Resume a session from a ticket for the presented client certificate."""
    issues = validate_ticket(ticket)
    if issues:
        return _rejected(ticket, "invalid ticket: " + "; ".join(issues), now)

    # 1. The ticket must still be inside its validity interval.
    if not check_ticket_times(ticket, now, policy):
        return _rejected(ticket, "ticket expired or not yet valid", now)

    # 2. The ticket must be bound to exactly this server key.
    if not check_ticket_key(ticket, server_key_id):
        return _rejected(ticket, "ticket not bound to this server key", now)

    # 3. The presented client identity must be re-verified against the ticket;
    #    a revoked or replaced certificate fails here.
    if not check_identity(ticket, cert):
        return _rejected(ticket, "client identity does not match ticket", now)

    # 4. Resumed parameters must not be weaker than the original session.
    if not check_strength(ticket, policy):
        return _rejected(ticket, "resumption strength below policy", now)

    return _accepted(ticket, now)


def validate_ticket(ticket: dict) -> list[str]:
    """Return structural problems found in a ticket."""
    issues: list[str] = []
    if not isinstance(ticket, dict):
        return ["ticket is not a mapping"]

    for field in ("issued_at", "expires_at"):
        value = ticket.get(field)
        if value is None:
            issues.append("missing " + field)
        elif not _is_number(value):
            issues.append("invalid " + field)

    issued_at = ticket.get("issued_at")
    expires_at = ticket.get("expires_at")
    if _is_number(issued_at) and _is_number(expires_at) and expires_at < issued_at:
        issues.append("expires_at precedes issued_at")

    key_id = ticket.get("key_id")
    if not isinstance(key_id, str) or not key_id.strip():
        issues.append("missing key_id")

    identity_digest = ticket.get("identity_digest")
    if not isinstance(identity_digest, str) or not identity_digest.strip():
        issues.append("missing identity_digest")

    return issues


def resume_batch(requests: list[dict], policy: dict) -> dict:
    """Resume several connections independently and return per-request results."""
    if not isinstance(requests, list):
        requests = []

    results: list[dict] = []
    for request in requests:
        if not isinstance(request, dict):
            results.append(_rejected(None, "invalid batch request", None))
            continue
        # Every connection is validated independently against its own ticket,
        # certificate, server key and timestamp.
        now = request.get("now")
        results.append(
            resume(
                request.get("ticket"),
                request.get("cert"),
                request.get("server_key_id"),
                now,
                policy,
            )
        )

    accepted = sum(1 for result in results if result.get("accepted") is True)
    return {
        "accepted": accepted,
        "rejected": len(results) - accepted,
        "results": results,
    }


def _accepted(ticket: dict, now: int) -> dict:
    return {
        "accepted": True,
        "reason": "accepted",
        "ticket_id": ticket.get("ticket_id"),
        "identity_digest": ticket.get("identity_digest"),
        "key_id": ticket.get("key_id"),
        "strength": ticket.get("strength"),
        "resumed_at": now,
    }


def _rejected(ticket: Any, reason: str, now: Any) -> dict:
    ticket = ticket if isinstance(ticket, dict) else {}
    return {
        "accepted": False,
        "reason": reason,
        "ticket_id": ticket.get("ticket_id"),
        "identity_digest": ticket.get("identity_digest"),
        "key_id": ticket.get("key_id"),
        "strength": ticket.get("strength"),
        "resumed_at": now,
    }