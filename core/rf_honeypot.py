"""Controlled, privacy-minimizing honeypot evidence primitives for RightsFrames-owned systems."""
from __future__ import annotations
import hashlib, hmac, json, secrets, time, uuid
from typing import Any

SCHEMA = "rf.honeypot.commitment.v1"
ENTRY_COMMITMENT = "honeypot.commitment"
ENTRY_INTERACTION = "honeypot.interaction"
ENTRY_CANARY = "honeypot.canary"
DOMAIN = b"RightsFrames-Honest-Honeypot-v1\x00"
MAX_BYTES = 262144
DOORS = frozenset({"agent_exit", "verify_notice", "decoy_area"})
DISPOSITIONS = frozenset({"opened", "declined", "challenged", "timed_out"})
ACTORS = frozenset({"unclassified", "known_agent", "authenticated_customer", "human"})

def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")

def _ledger(backend=None):
    if backend is not None:
        return backend
    try:
        from . import rf_core
    except ImportError:
        import rf_core
    return rf_core

def _digest(answer, classification, context, salt, nonce):
    body = {"schema": SCHEMA, "classification": classification, "answer": answer,
            "context": context, "salt": salt.hex(), "nonce": nonce}
    return hashlib.sha256(DOMAIN + canonical(body)).hexdigest()

def create_commitment(answer: Any, *, classification: str, context: dict | None = None,
                      backend=None) -> dict:
    """Commit before action. Caller must securely retain returned reveal material."""
    if classification not in {"real", "decoy"}:
        raise ValueError("classification must be real or decoy")
    context = {} if context is None else context
    if not isinstance(context, dict):
        raise ValueError("context must be an object")
    answer_raw, context_raw = canonical(answer), canonical(context)
    if len(answer_raw) > MAX_BYTES or len(context_raw) > 16384:
        raise ValueError("answer or context exceeds maximum size")
    salt, nonce = secrets.token_bytes(32), uuid.uuid4().hex
    digest = _digest(answer, classification, context, salt, nonce)
    entry = _ledger(backend).append_entry(ENTRY_COMMITMENT, {
        "schema": SCHEMA, "commitment_id": nonce, "commitment_sha256": digest,
        "classification": "hidden",
        "context_sha256": hashlib.sha256(context_raw).hexdigest(),
        "answer_bytes": len(answer_raw), "created_at_ns": time.time_ns()})
    return {"schema": SCHEMA, "commitment_id": nonce, "commitment_sha256": digest,
            "ledger_entry": entry,
            "reveal": {"classification": classification, "answer": answer, "context": context,
                       "salt": salt.hex(), "nonce": nonce},
            "warning": "Store reveal material securely; it cannot be recovered from the ledger."}

def verify_reveal(commitment_sha256: str, reveal: dict) -> bool:
    if not isinstance(commitment_sha256, str) or len(commitment_sha256) != 64 or not isinstance(reveal, dict):
        return False
    try:
        if reveal["classification"] not in {"real", "decoy"} or not isinstance(reveal["context"], dict):
            return False
        salt_hex = reveal["salt"]
        if not isinstance(salt_hex, str) or len(salt_hex) != 64:
            return False
        salt = bytes.fromhex(salt_hex)
        if len(salt) != 32:
            return False
        actual = _digest(reveal["answer"], reveal["classification"], reveal["context"], salt, reveal["nonce"])
        return hmac.compare_digest(actual, commitment_sha256)
    except (KeyError, TypeError, ValueError):
        return False

def choose_classification(*, real_weight: int = 1, decoy_weight: int = 1) -> str:
    if (type(real_weight) is not int or type(decoy_weight) is not int or real_weight < 1
            or decoy_weight < 1 or real_weight + decoy_weight > 10000):
        raise ValueError("weights must be positive integers; sum must not exceed 10000")
    return "real" if secrets.randbelow(real_weight + decoy_weight) < real_weight else "decoy"

def record_interaction(*, door: str, disposition: str, actor: str = "unclassified",
                       resource_id: str | None = None, backend=None) -> dict:
    """Record only fixed route IDs and enums; never accept IP, cookie, user-agent or raw URL."""
    if door not in DOORS or disposition not in DISPOSITIONS or actor not in ACTORS:
        raise ValueError("door, disposition or actor is not allowlisted")
    if resource_id is not None and (not isinstance(resource_id, str) or not 1 <= len(resource_id) <= 96
                                    or any(ord(c) < 32 for c in resource_id)):
        raise ValueError("resource_id must be a short opaque identifier")
    return _ledger(backend).append_entry(ENTRY_INTERACTION, {
        "schema": "rf.honeypot.interaction.v1", "door": door, "disposition": disposition,
        "actor": actor, "resource_id": resource_id, "recorded_at_ns": time.time_ns(),
        "privacy": "no_direct_network_identifier"})

def register_canary(*, canary_id: str, content_sha256: str, backend=None, anchor: bool = False) -> dict:
    """Register only a digest; optional anchor is not an RFC 3161 token or outside witness."""
    if not isinstance(canary_id, str) or not 1 <= len(canary_id) <= 96:
        raise ValueError("canary_id must be 1..96 characters")
    if not isinstance(content_sha256, str) or len(content_sha256) != 64:
        raise ValueError("content_sha256 must be a SHA-256 hex digest")
    try:
        bytes.fromhex(content_sha256)
    except ValueError:
        raise ValueError("content_sha256 must be hexadecimal") from None
    rf = _ledger(backend)
    entry = rf.append_entry(ENTRY_CANARY, {
        "schema": "rf.honeypot.canary.v1", "canary_id": canary_id,
        "content_sha256": content_sha256.lower(), "purpose": "controlled-decoy",
        "registered_at_ns": time.time_ns()})
    return {"entry": entry, "anchor": rf.create_anchor() if anchor else None}
