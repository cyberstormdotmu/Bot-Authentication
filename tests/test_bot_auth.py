from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests
from http_message_signatures import InvalidSignature

from bot_auth import (
    BotAuth,
    generate_nonce,
    jwk_thumbprint,
    parse_signature_agent,
    validate_nonce,
    verify_request,
)

TEST_DATA = Path(__file__).parent / "test_data"


def _load_json(name: str):
    return json.loads((TEST_DATA / name).read_text(encoding="utf-8"))


ARCH_VECTORS = [
    v
    for v in (
        _load_json("web_bot_auth_architecture_v1.json")
        + _load_json("web_bot_auth_architecture_v2.json")
    )
    if v["key"]["kty"] in ("OKP", "AKP")
]
DUAL_VECTORS = _load_json("web_bot_auth_dual_signature_v1.json")
SIG_AGENT_VECTORS = _load_json("web_bot_auth_signature_agent_v2.json")


@pytest.mark.parametrize(
    "vector",
    ARCH_VECTORS,
    ids=lambda v: f"{v['key']['kty']}-{v['label']}-{v.get('signature_agent_key', '')}",
)
def test_architecture_vectors(vector):
    """Interop: exact Signature-Input, signing, and verification for v1/v2 vectors."""
    created = datetime.fromtimestamp(vector["created_ms"] / 1000, tz=timezone.utc)
    expires = datetime.fromtimestamp(vector["expires_ms"] / 1000, tz=timezone.utc)

    wb = BotAuth([vector["key"]], signAgent=vector.get("signature_agent"))
    headers = wb.get_bot_signature_header(
        vector["target_url"],
        created=created,
        expires=expires,
        nonce=vector["nonce"],
        label=vector["label"],
        signature_agent_key=vector.get("signature_agent_key"),
    )
    assert headers["Signature-Input"] == vector["signature_input"]

    # Verify our generated signature
    signed_req = requests.Request("GET", vector["target_url"], headers=headers)
    res = verify_request(signed_req, [vector["key"]], now=created)
    assert res.parameters["keyid"] == jwk_thumbprint(vector["key"])

    # Verify the imported test vector signature directly
    vec_headers = {
        "Signature": vector["signature"],
        "Signature-Input": vector["signature_input"],
    }
    if "signature_agent" in vector:
        vec_headers["Signature-Agent"] = vector["signature_agent"]
    vec_req = requests.Request("GET", vector["target_url"], headers=vec_headers)
    vec_res = verify_request(vec_req, [vector["key"]], now=created)
    assert vec_res.label == vector["label"]
    assert vec_res.parameters["keyid"] == jwk_thumbprint(vector["key"])


@pytest.mark.parametrize("vector", DUAL_VECTORS, ids=lambda v: v["name"])
def test_dual_signature_vectors(vector):
    """Dual signatures: ML-DSA-44 preference, fallback, no downgrade on tamper."""
    now = datetime.fromtimestamp(vector["created_ms"] / 1000, tz=timezone.utc)
    keys = [entry["key"] for entry in vector["signatures"]]
    ed_entry = next(e for e in vector["signatures"] if e["key"]["kty"] == "OKP")
    pq_entry = next(e for e in vector["signatures"] if e["key"]["kty"] == "AKP")

    def _make_req(signature=vector["signature"]):
        hdrs = {
            "Signature": signature,
            "Signature-Input": vector["signature_input"],
        }
        if "signature_agent" in vector:
            hdrs["Signature-Agent"] = vector["signature_agent"]
        return requests.Request("GET", vector["target_url"], headers=hdrs)

    # Default selection prefers ML-DSA-44 over Ed25519
    res = verify_request(_make_req(), keys, now=now)
    assert res.label == pq_entry["label"]
    assert res.algorithm.algorithm_id == "ml-dsa-44"

    # Explicit label verifies each signature individually
    for entry in vector["signatures"]:
        res_labeled = verify_request(_make_req(), keys, label=entry["label"], now=now)
        assert res_labeled.label == entry["label"]

    # Unknown ML-DSA-44 key falls back to Ed25519
    res_fallback = verify_request(_make_req(), [ed_entry["key"]], now=now)
    assert res_fallback.label == ed_entry["label"]
    assert res_fallback.algorithm.algorithm_id == "ed25519"

    # Tampered ML-DSA-44 signature with known key must NOT downgrade to Ed25519
    marker = f"{pq_entry['label']}=:"
    idx = vector["signature"].index(marker) + len(marker) + 10
    flipped = "B" if vector["signature"][idx] == "A" else "A"
    tampered = vector["signature"][:idx] + flipped + vector["signature"][idx + 1 :]
    with pytest.raises(InvalidSignature):
        verify_request(_make_req(signature=tampered), keys, now=now)


def test_dual_signing_roundtrip():
    """BotAuth signs with all keys and formats bare Signature-Agent as dict."""
    keys = [e["key"] for e in DUAL_VECTORS[0]["signatures"]]
    wb = BotAuth(keys, signAgent="https://signature-agent.test")
    headers = wb.get_bot_signature_header("https://example.com/resource")

    assert (
        headers["Signature-Agent"]
        == 'sig1="https://signature-agent.test", sig2="https://signature-agent.test"'
    )
    req = requests.Request("GET", "https://example.com/resource", headers=headers)
    res_pq = wb.verify_request(req)
    res_ed = wb.verify_request(req, label="sig1")
    assert res_pq.algorithm.algorithm_id == "ml-dsa-44"
    assert res_ed.algorithm.algorithm_id == "ed25519"
    assert res_pq.nonce is None and res_ed.nonce is None


@pytest.mark.parametrize("vector", SIG_AGENT_VECTORS, ids=lambda v: v["name"])
def test_signature_agent_vectors(vector):
    """Signature-Agent parser handles draft-01 dictionary formats and type=cimd."""
    kind, entries = parse_signature_agent(vector["header"])
    assert kind == "current"
    assert entries == vector["entries"]


@pytest.mark.parametrize(
    "bad_uri",
    [
        "http://signature-agent.test",
        "https:///no-host",
        "https://\\backslash.test",
        "javascript:alert(1)",
    ],
)
def test_signature_agent_rejects_unsafe_uris(bad_uri):
    """Security: reject non-HTTPS or hostless URIs in Signature-Agent and discovery."""
    with pytest.raises(ValueError):
        parse_signature_agent(f'sig1="{bad_uri}"')
    wb = BotAuth([])
    with pytest.raises(ValueError):
        wb.get_remote_keys(bad_uri)


def test_profile_rejects_policy_violations():
    """Security: fail closed on expiry, uncovered Signature-Agent, alg mismatch."""
    ed_key = next(v["key"] for v in ARCH_VECTORS if v["key"]["kty"] == "OKP")
    pq_key = next(v["key"] for v in ARCH_VECTORS if v["key"]["kty"] == "AKP")
    created = datetime(2025, 1, 1, tzinfo=timezone.utc)
    expires = created + timedelta(minutes=5)

    wb = BotAuth([ed_key])
    headers = wb.get_bot_signature_header(
        "https://example.com/", created=created, expires=expires
    )

    # Expired request rejected
    req = requests.Request("GET", "https://example.com/", headers=headers)
    with pytest.raises(InvalidSignature):
        verify_request(req, [ed_key], now=expires + timedelta(minutes=1))

    # Uncovered Signature-Agent injected after signing rejected
    injected = {**headers, "Signature-Agent": 'sig1="https://evil.example"'}
    req_injected = requests.Request("GET", "https://example.com/", headers=injected)
    with pytest.raises(InvalidSignature):
        verify_request(req_injected, [ed_key], now=created)

    # Resolved key algorithm mismatching signed alg rejected
    with pytest.raises(InvalidSignature):
        verify_request(req, lambda _kid: pq_key, now=created)


def test_jwk_public_private_mismatch_rejected():
    """Security: reject JWKs whose public and private components disagree."""
    ed_key = dict(next(v["key"] for v in ARCH_VECTORS if v["key"]["kty"] == "OKP"))
    ed_key["x"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    with pytest.raises(ValueError):
        BotAuth([ed_key]).get_bot_signature_header("https://example.com/")

    pq_key = dict(next(v["key"] for v in ARCH_VECTORS if v["key"]["kty"] == "AKP"))
    pq_key["pub"] = "A" + pq_key["pub"][1:]
    with pytest.raises(ValueError):
        BotAuth([pq_key]).get_bot_signature_header("https://example.com/")


def test_nonce_generation_and_validation():
    """Nonce helper produces canonical 64-byte base64 and rejects malformed values."""
    nonce = generate_nonce()
    assert validate_nonce(nonce)
    assert not validate_nonce("short")
    assert not validate_nonce(12345)
    assert not validate_nonce(nonce.replace("=", "") + " ")
