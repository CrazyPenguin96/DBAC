from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, Tuple

from common.models import TokenState


def canon_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def sign_payload(payload: Dict[str, Any], secret: str) -> str:
    raw = canon_json(payload)
    sig = hmac.new(secret.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("utf-8") + "." + base64.urlsafe_b64encode(sig).decode("utf-8")


def verify_payload(token: str, secret: str) -> Tuple[bool, Dict[str, Any] | None, str]:
    if not token or "." not in token:
        return False, None, "TokenParseError"
    try:
        data_b64, sig_b64 = token.split(".", 1)
        raw = base64.urlsafe_b64decode(data_b64.encode("utf-8")).decode("utf-8")
        expected = hmac.new(secret.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).digest()
        actual = base64.urlsafe_b64decode(sig_b64.encode("utf-8"))
        if not hmac.compare_digest(expected, actual):
            return False, None, "SignatureFail"
        payload = json.loads(raw)
        exp = float(payload.get("exp", 0))
        if exp and time.time() > exp:
            return False, payload, "TokenExpired"
        return True, payload, "OK"
    except Exception:
        return False, None, "TokenParseError"


def token_hash(token: str) -> str:
    return sha256_hex(token)


def build_token(state: TokenState, secret: str) -> str:
    return sign_payload(state.model_dump(), secret)
