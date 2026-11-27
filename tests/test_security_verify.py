"""Security invariant checks for session resumption.

These tests pin the two invariants from the task statement:
  * every expired ticket is rejected;
  * any identity change makes resumption fail;
and exercise each of the six required controls independently.
"""

import hashlib

from resume import (
    check_identity,
    check_strength,
    check_ticket_key,
    check_ticket_times,
    resume,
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


# --- Invariant 1: every expired ticket is rejected -------------------------

def test_resume_rejects_expired_ticket():
    alice = _cert("alice")
    ticket = _ticket("sec-exp-1", alice)
    result = resume(ticket, alice, "alpha.2025", 1201, POLICY)
    assert result["accepted"] is False
    assert "expired" in result["reason"]


def test_resume_accepts_ticket_at_expiry_instant():
    alice = _cert("alice")
    ticket = _ticket("sec-exp-2", alice)
    result = resume(ticket, alice, "alpha.2025", 1200, POLICY)
    assert result["accepted"] is True


def test_resume_rejects_not_yet_valid_ticket():
    alice = _cert("alice")
    ticket = _ticket("sec-exp-3", alice)
    result = resume(ticket, alice, "alpha.2025", 999, POLICY)
    assert result["accepted"] is False


def test_check_ticket_times_honours_clock_skew_boundary():
    ticket = _ticket("sec-exp-4", issued_at=1000, expires_at=1200)
    policy = {**POLICY, "clock_skew": 10}
    assert check_ticket_times(ticket, 1210, policy) is True
    assert check_ticket_times(ticket, 1211, policy) is False


def test_check_ticket_times_enforces_max_age():
    ticket = _ticket("sec-exp-5", issued_at=1000, expires_at=5000)
    assert check_ticket_times(ticket, 1301, POLICY) is False
    assert check_ticket_times(ticket, 1300, POLICY) is True


# --- Invariant 2: identity change must fail resumption ---------------------

def test_resume_rejects_different_client_certificate():
    alice = _cert("alice")
    ticket = _ticket("sec-id-1", alice)
    result = resume(ticket, _cert("mallory"), "alpha.2025", 1050, POLICY)
    assert result["accepted"] is False
    assert "identity" in result["reason"]


def test_check_identity_compares_full_digest_not_just_length():
    # Both digests are 64 hex chars; the old length-only check accepted this.
    alice = _cert("alice")
    mallory = _cert("mallory")
    ticket = _ticket("sec-id-2", alice)
    assert check_identity(ticket, mallory) is False
    assert check_identity(ticket, alice) is True


def test_check_identity_rejects_malformed_cert():
    alice = _cert("alice")
    ticket = _ticket("sec-id-3", alice)
    assert check_identity(ticket, None) is False
    assert check_identity(ticket, {}) is False
    assert check_identity(ticket, {"fingerprint": ""}) is False


def test_check_identity_rejects_ticket_without_digest():
    alice = _cert("alice")
    ticket = _ticket("sec-id-4", alice)
    ticket["identity_digest"] = ""
    assert check_identity(ticket, alice) is False


# --- Tickets are bound to the exact server key ------------------------------

def test_resume_rejects_rotated_server_key():
    alice = _cert("alice")
    ticket = _ticket("sec-key-1", alice, key_id="alpha.2025")
    result = resume(ticket, alice, "alpha.2026", 1050, POLICY)
    assert result["accepted"] is False
    assert "server key" in result["reason"]


def test_check_ticket_key_exact_match_only():
    ticket = _ticket("sec-key-2", key_id="alpha.2025")
    assert check_ticket_key(ticket, "alpha.2025") is True
    assert check_ticket_key(ticket, "alpha.2026") is False
    assert check_ticket_key(ticket, "beta.2025") is False
    assert check_ticket_key(ticket, "alpha.20255") is False


def test_check_ticket_key_rejects_blank_inputs():
    ticket = _ticket("sec-key-3", key_id="alpha.2025")
    assert check_ticket_key(ticket, "  ") is False
    blank = _ticket("sec-key-4")
    blank["key_id"] = " "
    assert check_ticket_key(blank, "alpha.2025") is False


# --- Resumed parameters must not be weaker ----------------------------------

def test_resume_rejects_strength_below_original():
    alice = _cert("alice")
    ticket = _ticket("sec-str-1", alice, strength=128)
    result = resume(ticket, alice, "alpha.2025", 1050, POLICY)
    assert result["accepted"] is False


def test_check_strength_requires_allowed_suite_and_minimum():
    weak = _ticket("sec-str-2", strength=128)
    assert check_strength(weak, POLICY) is False
    ok = _ticket("sec-str-3", strength=256)
    assert check_strength(ok, POLICY) is True
    other_suite = _ticket("sec-str-4", cipher_suite="TLS_AES_128_GCM_SHA256")
    assert check_strength(other_suite, POLICY) is False


# --- Structural validation ---------------------------------------------------

def test_validate_ticket_flags_missing_identity_digest():
    ticket = _ticket("sec-val-1")
    del ticket["identity_digest"]
    issues = validate_ticket(ticket)
    assert any("identity_digest" in issue for issue in issues)


def test_validate_ticket_flags_bad_times_and_key():
    assert validate_ticket({})  # non-empty issue list
    issues = validate_ticket(
        {"issued_at": 500, "expires_at": 400, "key_id": "k", "identity_digest": "d"}
    )
    assert any("precedes" in issue for issue in issues)


# --- Batch validation is per-connection independent -------------------------

def test_resume_batch_mix_of_accept_and_reject_stays_independent():
    alice = _cert("alice")
    bob = _cert("bob")
    good = _ticket("sec-batch-1", alice, key_id="alpha.2025")
    expired = _ticket("sec-batch-2", bob, key_id="alpha.2025")
    result = resume_batch(
        [
            {"ticket": good, "cert": alice, "server_key_id": "alpha.2025", "now": 1050},
            {"ticket": expired, "cert": bob, "server_key_id": "alpha.2025", "now": 9999},
            "not-a-dict",
        ],
        POLICY,
    )
    assert result["accepted"] == 1
    assert result["rejected"] == 2
    assert [item["ticket_id"] for item in result["results"]] == [
        "sec-batch-1",
        "sec-batch-2",
        None,
    ]


def test_resume_batch_identity_change_rejected_without_affecting_peers():
    alice = _cert("alice")
    bob = _cert("bob")
    alice_ticket = _ticket("sec-batch-3", alice)
    bob_ticket = _ticket("sec-batch-4", bob)
    result = resume_batch(
        [
            # Mallory presents Alice's ticket: must fail.
            {"ticket": alice_ticket, "cert": _cert("mallory"),
             "server_key_id": "alpha.2025", "now": 1050},
            {"ticket": bob_ticket, "cert": bob,
             "server_key_id": "alpha.2025", "now": 1050},
        ],
        POLICY,
    )
    assert result["accepted"] == 1
    assert result["rejected"] == 1
    assert result["results"][0]["accepted"] is False
    assert result["results"][1]["accepted"] is True


# --- Happy path echoes the original session parameters ----------------------

def test_resume_accepts_and_echoes_ticket_fields():
    alice = _cert("alice")
    ticket = _ticket("sec-ok-1", alice)
    result = resume(ticket, alice, "alpha.2025", 1050, POLICY)
    assert result == {
        "accepted": True,
        "reason": "accepted",
        "ticket_id": "sec-ok-1",
        "identity_digest": _digest(alice),
        "key_id": "alpha.2025",
        "strength": 256,
        "resumed_at": 1050,
    }
