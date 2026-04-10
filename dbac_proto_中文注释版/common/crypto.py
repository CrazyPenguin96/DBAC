# -*- coding: utf-8 -*-
# 加密工具：确定性序列化、SHA256、Ed25519 签名/验签、nonce 生成。

from __future__ import annotations

import base64
import hashlib
import json
import os
from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canon_json(obj) -> bytes:
    # Deterministic JSON for hashing/signing
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def new_nonce(n: int = 16) -> str:
    return base64.urlsafe_b64encode(os.urandom(n)).decode("utf-8").rstrip("=")


def sign_ed25519(sk_b64: str, msg: bytes) -> str:
    sk = SigningKey(base64.b64decode(sk_b64))
    sig = sk.sign(msg).signature
    return base64.b64encode(sig).decode("utf-8")


def verify_ed25519(vk_b64: str, msg: bytes, sig_b64: str) -> bool:
    vk = VerifyKey(base64.b64decode(vk_b64))
    try:
        vk.verify(msg, base64.b64decode(sig_b64))
        return True
    except BadSignatureError:
        return False
