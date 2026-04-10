"""common.utils
=================

该模块提供原型系统中多处复用的工具函数，主要包括：

1) 单调时钟与时间戳：
   - mono_ns(): 获取单调时钟（ns），用于计算 duration（不受系统时间校准影响）
   - unix_ms(): 获取 Unix 时间戳（ms），用于业务语义（如 token 过期）

2) 工单/JIT Token（HMAC）：
   - sign_token(): 生成携带 exp_ms 的 HMAC token
   - verify_token(): 验证 token 并解析 payload（用于会话属性注入）

   注意：该实现用于实验复现，不是生产级安全方案。生产环境应考虑
   密钥管理、轮换、TLS、重放防护、审计与合规要求等。

3) 资源路径匹配：
   - match_object(): 简化的 object pattern 匹配（支持 '*' 作为前缀通配）

以上工具与论文“边缘执行与治理闭环”中提出的关键机制直接对应：
- 端到端时延分解依赖单调时钟；
- 临时授权/撤销依赖 token 过期语义；
- policy target 的 object 需要快速匹配。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, Tuple


def mono_ns() -> int:
    """获取单调时钟（纳秒）。

    单调时钟只用于计算时间间隔（duration），不会因 NTP 校时或系统时间回拨而倒退。
    因此适合在论文实验中统计 P95/P99、抖动等指标。

    Returns:
        int: 单调时间（ns）
    """
    return time.monotonic_ns()


def unix_ms() -> int:
    """获取 Unix 时间戳（毫秒）。

    Unix 时间戳用于“业务语义时间”，例如 token.exp_ms、属性快照 ts_unix_ms。

    Returns:
        int: 当前时间戳（ms）
    """
    return int(time.time() * 1000)


def sign_token(payload: Dict[str, Any], secret: str) -> str:
    """生成 HMAC token。

    Token 格式（简化）：
    base64url(payload_json) + '.' + base64url(hmac_sha256(payload_json))

    Args:
        payload: 要签名的载荷（dict）。建议包含 exp_ms 字段表示过期时间。
        secret: HMAC 密钥（字符串）

    Returns:
        str: token 字符串
    """
    # 1) 将 payload 序列化为紧凑 JSON，确保签名输入稳定可复现
    body = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')

    # 2) HMAC-SHA256 生成签名
    sig = hmac.new(secret.encode('utf-8'), body, hashlib.sha256).digest()

    # 3) base64url 编码，去掉 '=' padding 便于 URL 传输
    b64_body = base64.urlsafe_b64encode(body).decode('utf-8').rstrip('=')
    b64_sig = base64.urlsafe_b64encode(sig).decode('utf-8').rstrip('=')

    return f'{b64_body}.{b64_sig}'


def verify_token(token: str, secret: str) -> Tuple[bool, Dict[str, Any]]:
    """验证 token，并解析 payload。

    该函数同时检查：
    - HMAC 是否匹配（防篡改）
    - exp_ms 是否过期（若存在 exp_ms）

    Args:
        token: token 字符串
        secret: HMAC 密钥

    Returns:
        (bool, dict): (是否有效, payload)
    """
    try:
        b64_body, b64_sig = token.split('.', 1)

        # base64url 解码时需要补齐 '=' padding
        def _pad(s: str) -> str:
            """为 base64url 字符串补齐 '=' padding（解码所需）。"""
            return s + '=' * (-len(s) % 4)

        body = base64.urlsafe_b64decode(_pad(b64_body).encode('utf-8'))
        sig = base64.urlsafe_b64decode(_pad(b64_sig).encode('utf-8'))

        # 重新计算签名并做常量时间比较，避免时序侧信道
        expect = hmac.new(secret.encode('utf-8'), body, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expect):
            return False, {}

        payload: Dict[str, Any] = json.loads(body.decode('utf-8'))

        # 若 token 指定 exp_ms，则检查是否过期
        exp_ms = int(payload.get('exp_ms', 0) or 0)
        if exp_ms and unix_ms() > exp_ms:
            return False, payload

        return True, payload
    except Exception:
        # 任何解析/解码异常均视为无效 token
        return False, {}


def match_object(pattern: str, object_id: str) -> bool:
    """资源路径通配匹配（简化版）。

    规则：
    - 若 pattern 以 '*' 结尾，则表示前缀匹配（/plant1/line1/*）
    - 否则要求完全相等

    该实现的目标是：在边缘 PEP 上实现极低成本匹配，用于候选策略过滤。

    Args:
        pattern: 策略中的 object pattern
        object_id: 实际访问资源 ID

    Returns:
        bool: 是否匹配
    """
    if not pattern:
        return False

    # '*' 仅支持“后缀通配任意字符串”，即前缀匹配
    if pattern.endswith('*'):
        return object_id.startswith(pattern[:-1])

    return pattern == object_id
