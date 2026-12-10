"""Web Bot Auth Library (draft-ietf-webbotauth-httpsig-protocol-01)."""

from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import json
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import http_sf
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
)
from http_message_signatures import (
    HTTPMessageSigner,
    HTTPMessageVerifier,
    HTTPSignatureAlgorithm,
    InvalidSignature,
    MappingKeyResolver,
    VerifyResult,
    algorithms,
)
from http_message_signatures.structures import get_header_fields

try:
    __version__ = importlib.metadata.version("bot-auth")
except importlib.metadata.PackageNotFoundError:
    __version__ = "0.3.2"

HTTP_MESSAGE_SIGNATURE_TAG = "web-bot-auth"
SIGNATURE_AGENT_HEADER = "signature-agent"
HTTP_MESSAGE_SIGNATURES_DIRECTORY = "/.well-known/http-message-signatures-directory"
NONCE_LENGTH_IN_BYTES = 64

ALGORITHMS: dict[str, type[HTTPSignatureAlgorithm]] = {
    "ml-dsa-44": algorithms.ML_DSA_44,
    "ed25519": algorithms.ED25519,
}
DEFAULT_ALGORITHMS: tuple[str, ...] = ("ml-dsa-44", "ed25519")

_HTTPS_WITH_HOST = re.compile(r"^https://[^/\\?#]", re.IGNORECASE)
_CIMD_TOKEN = http_sf.Token("cimd")


def _b64url_decode(val: str) -> bytes:
    if not isinstance(val, str) or len(val) % 4 == 1:
        raise ValueError("Invalid base64url value")
    return base64.b64decode(
        val.replace("-", "+").replace("_", "/") + "=" * (-len(val) % 4), validate=True
    )


def _b64url_encode(val: bytes) -> str:
    return base64.urlsafe_b64encode(val).decode("ascii").rstrip("=")


def generate_nonce() -> str:
    """Return a fresh 64-byte base64-encoded nonce."""
    return base64.b64encode(secrets.token_bytes(NONCE_LENGTH_IN_BYTES)).decode("ascii")


def validate_nonce(nonce: object) -> bool:
    """Check whether nonce is a canonical base64 or base64url 64-byte value."""
    if not isinstance(nonce, str):
        return False
    try:
        raw = _b64url_decode(nonce)
    except ValueError:
        return False
    return len(raw) == NONCE_LENGTH_IN_BYTES and nonce in (
        base64.b64encode(raw).decode("ascii"),
        _b64url_encode(raw),
    )


def _jwk_algorithm(jwk: Mapping[str, Any]) -> str:
    kty, alg = jwk.get("kty"), jwk.get("alg")
    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        if alg not in (None, "Ed25519", "EdDSA"):
            raise ValueError("Ed25519 JWK alg must be Ed25519 or EdDSA when present")
        return "ed25519"
    if kty == "AKP" and alg == "ML-DSA-44":
        return "ml-dsa-44"
    raise ValueError("JWK must be Ed25519 or ML-DSA-44")


def _load_key(jwk: Mapping[str, Any], *, private: bool) -> tuple[str, Any]:
    alg = _jwk_algorithm(jwk)
    if alg == "ed25519":
        if not private and "x" in jwk:
            return alg, Ed25519PublicKey.from_public_bytes(_b64url_decode(jwk["x"]))
        key = Ed25519PrivateKey.from_private_bytes(_b64url_decode(jwk["d"]))
        pub = key.public_key()
        if "x" in jwk and _b64url_encode(pub.public_bytes_raw()) != jwk["x"]:
            raise ValueError("Ed25519 JWK public component 'x' does not match 'd'")
        return alg, key if private else pub
    if not private and "pub" in jwk:
        return alg, MLDSA44PublicKey.from_public_bytes(_b64url_decode(jwk["pub"]))
    key = MLDSA44PrivateKey.from_seed_bytes(_b64url_decode(jwk["priv"]))
    pub = key.public_key()
    if "pub" in jwk and _b64url_encode(pub.public_bytes_raw()) != jwk["pub"]:
        raise ValueError("ML-DSA-44 JWK 'pub' does not match 'priv'")
    return alg, key if private else pub


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """Compute the RFC 8037 / RFC 9964 SHA-256 JWK thumbprint."""
    kty = jwk.get("kty")
    if kty == "AKP":
        pub = jwk.get("pub") or (
            _b64url_encode(_load_key(jwk, private=False)[1].public_bytes_raw())
            if "priv" in jwk
            else None
        )
        if not isinstance(jwk.get("alg"), str) or not isinstance(pub, str):
            raise ValueError("AKP JWK requires alg and pub")
        canonical = {"alg": jwk["alg"], "kty": "AKP", "pub": pub}
    elif kty == "OKP":
        x = jwk.get("x") or (
            _b64url_encode(_load_key(jwk, private=False)[1].public_bytes_raw())
            if "d" in jwk
            else None
        )
        if not isinstance(jwk.get("crv"), str) or not isinstance(x, str):
            raise ValueError("OKP JWK requires crv and x")
        canonical = {"crv": jwk["crv"], "kty": "OKP", "x": x}
    else:
        raise ValueError(f"Unsupported key type: {kty}")
    encoded = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode()
    return _b64url_encode(hashlib.sha256(encoded).digest())


def _validate_discovery_uri(uri: str) -> str:
    if not isinstance(uri, str) or not _HTTPS_WITH_HOST.match(uri):
        raise ValueError("Signature-Agent URI must use https with a host")
    parsed = urlparse(uri)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Signature-Agent URI must use https with a host")
    return uri


def parse_signature_agent(header: str) -> tuple[str, list[dict[str, str]]]:
    """Parse a Signature-Agent header into ('current' | 'legacy', entries)."""
    raw = header.encode("ascii")
    try:
        dictionary = http_sf.parse(raw, tltype="dictionary")
    except Exception:
        dictionary = None
    if isinstance(dictionary, dict):
        if not dictionary:
            raise ValueError("Signature-Agent header must not be empty")
        entries: list[dict[str, str]] = []
        for label, (uri, params) in dictionary.items():
            if not isinstance(uri, str):
                raise ValueError("Signature-Agent values must be strings")
            if params and params != {"type": _CIMD_TOKEN}:
                continue
            _validate_discovery_uri(uri)
            entries.append(
                {"label": label, "uri": uri, **({"type": "cimd"} if params else {})}
            )
        return "current", entries
    uri, params = http_sf.parse(raw, tltype="item")
    if not isinstance(uri, str) or params:
        raise ValueError("Legacy Signature-Agent must be a bare string")
    _validate_discovery_uri(uri)
    return "legacy", [{"label": "", "uri": uri}]


class _Verifier(HTTPMessageVerifier):
    def __init__(
        self,
        *,
        signature_algorithm: type[HTTPSignatureAlgorithm],
        key_resolver: MappingKeyResolver,
        clock_skew: timedelta,
        now: datetime | None,
    ) -> None:
        super().__init__(
            signature_algorithm=signature_algorithm, key_resolver=key_resolver
        )
        self.max_clock_skew = clock_skew
        self._now = now

    def validate_created_and_expires(
        self, sig_input: Any, max_age: timedelta | None = None
    ) -> None:
        if self._now is None:
            return super().validate_created_and_expires(sig_input, max_age=max_age)
        min_t, max_t = self._now - self.max_clock_skew, self._now + self.max_clock_skew
        created = self._parse_integer_timestamp(sig_input.params["created"], "created")
        expires = self._parse_integer_timestamp(sig_input.params["expires"], "expires")
        if created > max_t:
            raise InvalidSignature('Signature "created" parameter is in the future')
        if expires < min_t:
            raise InvalidSignature('Signature "expires" parameter is in the past')
        if max_age is not None and created + max_age < min_t:
            raise InvalidSignature(f"Signature age exceeds maximum age {max_age}")


def _rank_candidates(
    sig_inputs: Mapping[str, Any], allowed: Sequence[str]
) -> list[list[str]]:
    candidates: list[tuple[str, int | None]] = []
    for label, (members, params) in sig_inputs.items():
        if (
            not isinstance(members, list)
            or params.get("tag") != HTTP_MESSAGE_SIGNATURE_TAG
        ):
            continue
        alg = params.get("alg")
        if alg is not None and not isinstance(alg, str):
            raise InvalidSignature("Signature 'alg' must be a string")
        if alg is None or alg in allowed:
            candidates.append((label, None if alg is None else allowed.index(alg)))
    if not candidates:
        raise InvalidSignature("No matching web-bot-auth signature found")
    if len(candidates) == 1:
        return [[candidates[0][0]]]
    if any(rank is None for _, rank in candidates):
        raise InvalidSignature("Explicit label required when signatures omit alg")
    groups: dict[int, list[str]] = {}
    for label, rank in candidates:
        groups.setdefault(rank, []).append(label)  # type: ignore[arg-type]
    ranked = [groups[r] for r in sorted(groups)]
    if len(ranked[0]) > 1:
        raise InvalidSignature("Explicit label required for tied top algorithm")
    return ranked


def _validate_profile(
    label: str,
    members: list[tuple[Any, dict[str, Any]]],
    params: Mapping[str, Any],
    headers: Mapping[str, str],
) -> None:
    if not isinstance(params.get("keyid"), str) or not params["keyid"]:
        raise InvalidSignature("keyid must be a non-empty string")
    created, expires = params.get("created"), params.get("expires")
    if type(created) is not int or type(expires) is not int or created > expires:
        raise InvalidSignature("created and expires must be ordered integers")
    if not any(
        name in ("@authority", "@target-uri") and not cparams
        for name, cparams in members
    ):
        raise InvalidSignature("signature must cover bare @authority or @target-uri")
    agent_header = headers.get(SIGNATURE_AGENT_HEADER)
    if agent_header is None:
        return
    try:
        kind, entries = parse_signature_agent(agent_header)
    except Exception as exc:
        raise InvalidSignature(f"Malformed Signature-Agent: {exc}") from exc
    if kind == "legacy":
        if not any(
            name == SIGNATURE_AGENT_HEADER and not cparams for name, cparams in members
        ):
            raise InvalidSignature("signature must cover signature-agent")
        return
    keys = [
        cparams["key"]
        for name, cparams in members
        if name == SIGNATURE_AGENT_HEADER
        and list(cparams) == ["key"]
        and isinstance(cparams["key"], str)
    ]
    agent_key = label if label in keys else (keys[0] if len(keys) == 1 else None)
    if agent_key is None or not any(e["label"] == agent_key for e in entries):
        raise InvalidSignature("signature must cover its own Signature-Agent member")


def _parse_signature_input(raw: str) -> dict[str, Any]:
    def _reject_dup(key: str, ctx: str) -> None:
        if ctx == "dictionary":
            raise InvalidSignature(f'Duplicate signature label "{key}"')

    try:
        return http_sf.parse(
            raw.encode("ascii"), tltype="dictionary", on_duplicate_key=_reject_dup
        )
    except InvalidSignature:
        raise
    except Exception as exc:
        raise InvalidSignature(f"Malformed Signature-Input: {exc}") from exc


def verify_request(
    message: Any,
    keys: Sequence[Mapping[str, Any]] | Callable[[str], Mapping[str, Any] | None],
    *,
    allowed_algorithms: Sequence[str] = DEFAULT_ALGORITHMS,
    label: str | None = None,
    max_age: timedelta | None = timedelta(days=1),
    clock_skew: timedelta = timedelta(seconds=5),
    now: datetime | None = None,
    require_components: Sequence[str] = (),
) -> VerifyResult:
    """Verify a Web Bot Auth HTTP Message Signature on a request."""
    headers = {k.lower(): v for k, v in get_header_fields(message.headers).items()}
    if "signature-input" not in headers:
        raise InvalidSignature('Expected "Signature-Input" header field')
    sig_inputs = _parse_signature_input(headers["signature-input"])
    groups = (
        [[label]]
        if label is not None
        else _rank_candidates(sig_inputs, allowed_algorithms)
    )
    lookup = keys if callable(keys) else {jwk_thumbprint(k): k for k in keys}.get
    last_error: Exception | None = None

    for group in groups:
        if len(group) > 1:
            raise InvalidSignature("Explicit label required for tied algorithm")
        cand = group[0]
        entry = sig_inputs.get(cand)
        if entry is None or not isinstance(entry[0], list):
            raise InvalidSignature(f'Signature-Input "{cand}" missing or invalid')
        members, params = entry
        _validate_profile(cand, members, params, headers)
        kid = params["keyid"]
        jwk = lookup(kid)
        if jwk is None:
            last_error = InvalidSignature(f'Unknown key "{kid}"')
            continue
        alg_name, pub_key = _load_key(jwk, private=False)
        if alg_name not in allowed_algorithms:
            raise InvalidSignature(f'Algorithm "{alg_name}" is not allowed')
        verifier = _Verifier(
            signature_algorithm=ALGORITHMS[alg_name],
            key_resolver=MappingKeyResolver(
                public_keys={kid: pub_key}, private_keys={}
            ),
            clock_skew=clock_skew,
            now=now,
        )
        return verifier.verify(
            message,
            max_age=max_age,
            expect_tag=HTTP_MESSAGE_SIGNATURE_TAG,
            expect_label=cand,
            require_components=require_components,
        )[0]

    raise last_error or InvalidSignature("Unable to resolve verification key")


class BotAuth:
    """Sign and verify HTTP requests using Web Bot Auth."""

    def __init__(
        self, localKeys: Sequence[Mapping[str, Any]], signAgent: str | None = None
    ) -> None:
        self.localKeys = list(localKeys)
        self.signAgent = signAgent
        self._cached: tuple[list[dict[str, Any]], list[tuple[str, Any]]] | None = None

    def _signers(self) -> list[tuple[str, HTTPMessageSigner]]:
        if self._cached is None or self._cached[0] != self.localKeys:
            signers = []
            for jwk in self.localKeys:
                alg, priv = _load_key(jwk, private=True)
                kid = jwk_thumbprint(jwk)
                resolver = MappingKeyResolver(public_keys={}, private_keys={kid: priv})
                signers.append(
                    (
                        kid,
                        HTTPMessageSigner(
                            signature_algorithm=ALGORITHMS[alg], key_resolver=resolver
                        ),
                    )
                )
            self._cached = ([dict(k) for k in self.localKeys], signers)
        return self._cached[1]

    def get_local_keys(self) -> list[Mapping[str, Any]]:
        return self.localKeys

    def get_remote_header(self, url: str, timeout: float = 10.0) -> Any:
        res = requests.get(url, timeout=timeout)
        res.raise_for_status()
        return res.headers

    def get_remote_keys(self, url: str, timeout: float = 10.0) -> Any:
        """Fetch remote JWKS directory over HTTPS."""
        _validate_discovery_uri(url)
        domain = urlparse(url).netloc
        res = requests.get(
            f"https://{domain}{HTTP_MESSAGE_SIGNATURES_DIRECTORY}", timeout=timeout
        )
        res.raise_for_status()
        return res.json()

    def _prepare_signature_agent(
        self, labels: Sequence[str], signature_agent_key: str | None
    ) -> tuple[str | None, list[str | None]]:
        if not self.signAgent:
            return None, [None] * len(labels)
        try:
            kind, entries = parse_signature_agent(self.signAgent)
        except Exception:
            uri = _validate_discovery_uri(self.signAgent)
            keys = [signature_agent_key or lbl for lbl in labels]
            header = ", ".join(f'{k}="{uri}"' for k in dict.fromkeys(keys))
            return header, [f'"{SIGNATURE_AGENT_HEADER}";key="{k}"' for k in keys]
        if kind == "legacy":
            return self.signAgent, [SIGNATURE_AGENT_HEADER] * len(labels)
        entry_labels = {e["label"] for e in entries}
        covered: list[str | None] = []
        for lbl in labels:
            key = signature_agent_key or lbl
            if key not in entry_labels:
                raise ValueError(f"Signature-Agent has no supported member {key}")
            covered.append(f'"{SIGNATURE_AGENT_HEADER}";key="{key}"')
        return self.signAgent, covered

    def get_bot_signature_header(
        self,
        url: str,
        *,
        created: datetime | None = None,
        expires: datetime | None = None,
        nonce: str | None = None,
        label: str | None = None,
        target: str = "@authority",
        signature_agent_key: str | None = None,
    ) -> dict[str, str]:
        """Build Signature, Signature-Input, and optional Signature-Agent headers."""
        if target not in ("@authority", "@target-uri"):
            raise ValueError("target must be '@authority' or '@target-uri'")
        signers = self._signers()
        if not signers:
            raise ValueError("At least one signing key is required")
        created_dt = created or datetime.now(timezone.utc)
        expires_dt = expires or (created_dt + timedelta(minutes=5))
        if created_dt > expires_dt:
            raise ValueError("created must not be after expires")
        if label is not None and len(signers) > 1:
            raise ValueError("Explicit label requires a single signing key")
        labels = [label] if label else [f"sig{i + 1}" for i in range(len(signers))]
        agent_header, agent_comps = self._prepare_signature_agent(
            labels, signature_agent_key
        )
        request = requests.Request(
            "GET",
            url,
            headers={"Signature-Agent": agent_header} if agent_header else {},
        )
        for idx, ((kid, signer), sig_label, agent_comp) in enumerate(
            zip(signers, labels, agent_comps)
        ):
            signer.sign(
                request,
                key_id=kid,
                covered_component_ids=(target, agent_comp) if agent_comp else (target,),
                created=created_dt,
                expires=expires_dt,
                nonce=nonce,
                tag=HTTP_MESSAGE_SIGNATURE_TAG,
                label=sig_label,
                append_if_signature_exists=(idx > 0),
            )
        result = {
            "Signature-Input": request.headers["Signature-Input"],
            "Signature": request.headers["Signature"],
        }
        if agent_header:
            result["Signature-Agent"] = agent_header
        return result

    def verify_request(
        self,
        message: Any,
        keys: (
            Sequence[Mapping[str, Any]]
            | Callable[[str], Mapping[str, Any] | None]
            | None
        ) = None,
        **kwargs: Any,
    ) -> VerifyResult:
        """Verify a signed request using provided keys or self.localKeys."""
        return verify_request(
            message, self.localKeys if keys is None else keys, **kwargs
        )


__all__ = [
    "ALGORITHMS",
    "BotAuth",
    "DEFAULT_ALGORITHMS",
    "HTTP_MESSAGE_SIGNATURES_DIRECTORY",
    "HTTP_MESSAGE_SIGNATURE_TAG",
    "NONCE_LENGTH_IN_BYTES",
    "SIGNATURE_AGENT_HEADER",
    "VerifyResult",
    "__version__",
    "generate_nonce",
    "jwk_thumbprint",
    "parse_signature_agent",
    "validate_nonce",
    "verify_request",
]
