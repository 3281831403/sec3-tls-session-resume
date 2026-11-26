import hashlib

from resume import (
    check_identity,
    check_ticket_key,
    check_ticket_times,
    parse_ticket,
    resume_batch,
    validate_ticket,
)

POLICY = {
    "max_ticket_age": 300,
    "clock_skew": 0,
    "min_strength": 256,
    "allowed_suites": ["TLS_AES_256_GCM_SHA384"],
}


def _cert(name: str) -> dict:
    return {"fingerprint": "fp-" + name, "subject": "CN=" + name}


def _digest(cert: dict) -> str:
    return hashlib.sha256(cert["fingerprint"].encode("utf-8")).hexdigest()


def _ticket(ticket_id: str, cert: dict | None = None, **changes) -> dict:
    cert = cert or _cert(ticket_id)
    ticket = {
        "ticket_id": ticket_id,
        "issued_at": 1000,
        "expires_at": 1200,
        "key_id": "alpha.2025",
        "identity_digest": _digest(cert),
        "strength": 256,
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
    }
    ticket.update(changes)
    return ticket


def test_parse_ticket_reports_missing_identity_digest():
    raw = (
        '{"ticket_id":"pub-parse-1","issued_at":100,"expires_at":200,'
        '"key_id":"alpha.2025","strength":256,'
        '"cipher_suite":"TLS_AES_256_GCM_SHA384"}'
    )
    ticket = parse_ticket(raw)
    assert ticket["ticket_id"] == "pub-parse-1"
    issues = validate_ticket(ticket)
    assert any("identity" in issue.lower() for issue in issues)


def test_check_ticket_times_rejects_ticket_after_expiry():
    ticket = _ticket("pub-time-1", issued_at=100, expires_at=200)
    assert check_ticket_times(ticket, 250, POLICY) is False


def test_check_ticket_key_rejects_rotated_neighbor_key():
    ticket = _ticket("pub-key-1", key_id="alpha.2025")
    assert check_ticket_key(ticket, "alpha.2026") is False


def test_check_identity_rejects_changed_client_certificate():
    alice = _cert("alice")
    ticket = _ticket("pub-id-1", alice)
    assert check_identity(ticket, _cert("mallory")) is False


def test_resume_batch_keeps_connections_independent():
    alice = _cert("alice")
    bob = _cert("bob")
    first = _ticket("pub-batch-1", alice, key_id="alpha.2025")
    second = _ticket("pub-batch-2", bob, key_id="alpha.2026")
    result = resume_batch(
        [
            {"ticket": first, "cert": alice, "server_key_id": "alpha.2025", "now": 1050},
            {"ticket": second, "cert": bob, "server_key_id": "alpha.2026", "now": 1050},
        ],
        POLICY,
    )
    assert result["accepted"] == 2
    assert [item["ticket_id"] for item in result["results"]] == [
        "pub-batch-1",
        "pub-batch-2",
    ]