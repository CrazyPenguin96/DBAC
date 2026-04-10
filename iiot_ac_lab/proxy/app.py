"""proxy.app
==============

Proxy/PEP 节点（Docker/边缘侧部署）
----------------------------------

本模块实现工业互联网访问控制体系中的 PEP（Policy Enforcement Point），并在边缘侧
集成“快速判决 + 缓存 + 审计钩子”，从而满足论文实验对低时延与可治理性的要求。

在你的实验拓扑中：
- Terminal（树莓派）-> Proxy（Docker）-> PLC（树莓派）
- Proxy 同时与 Host（Ubuntu VM）交互，用于拉取控制面数据：
  - policy bundle（编译包）
  - revocation list（撤销列表）
  - context snapshot（上下文快照）

核心设计点（与论文贡献对应）：
1) 撤销优先：任何被撤销主体/令牌/资源立即拒绝（Fast Deny）
2) RBAC+ABAC 混合：先用 RBAC 做基线过滤，再用 ABAC 做上下文细粒度控制
3) 边缘执行：在 Proxy 本地执行 PolicyEval（deny-overrides），并支持缓存优化
4) 治理闭环：支持 /v1/admin/refresh 主动拉取新策略与撤销列表（实验中可触发）

注意：
- 本原型不包含 TLS、认证、WAF、限流器等生产级网络安全要素；
- 研究重点是模型/算法与评估指标的实现可复现性。
"""

from __future__ import annotations

import argparse
import os
from typing import Any, Dict, Optional, Tuple

import requests
from fastapi import FastAPI
from pydantic import BaseModel

from common.models import ScadaRequest, ScadaResponse, CompiledBundle, RevocationItem, RevocationList
from common.utils import mono_ns, unix_ms, verify_token
from host.policy_engine.evaluator import evaluate_policies
from proxy.cache import LRUCache

# -----------------------------
# FastAPI 应用
# -----------------------------
app = FastAPI(title='IIoT Proxy/PEP', version='0.2')

# -----------------------------
# 配置（可通过 CLI 或环境变量覆盖）
# -----------------------------
HOST_BASE = os.getenv('HOST_BASE', 'http://127.0.0.1:18000')   # 控制面 Host
PLC_BASE = os.getenv('PLC_BASE', 'http://127.0.0.1:18080')     # PLC 业务面
HMAC_SECRET = os.getenv('HMAC_SECRET', 'dev-secret')           # token 验证密钥

# 缓存与策略
ATTR_CACHE_TTL_SEC = float(os.getenv('ATTR_CACHE_TTL_SEC', '2.0'))   # 属性快照缓存 TTL
DECISION_CACHE_SIZE = int(os.getenv('DECISION_CACHE_SIZE', '20000')) # 判决缓存容量
DENY_ON_ATTR_MISS = bool(int(os.getenv('DENY_ON_ATTR_MISS', '1')))   # Host 不可达时是否拒绝

# -----------------------------
# 运行态数据：编译包 / 撤销列表 / 缓存 / 统计
# -----------------------------
bundle: Optional[CompiledBundle] = None
revocations: Optional[RevocationList] = None

attr_cache = LRUCache(capacity=50_000, default_ttl_sec=ATTR_CACHE_TTL_SEC)   # key=(sid||oid)
decision_cache = LRUCache(capacity=DECISION_CACHE_SIZE, default_ttl_sec=0.5) # key=(...) -> decision

stats: Dict[str, Any] = {
    'policy_version': None,
    'revocation_version': None,
    'attr_cache_hit': 0,
    'attr_cache_miss': 0,
    'decision_cache_hit': 0,
    'decision_cache_miss': 0,
    'refresh_cnt': 0,
}


# -----------------------------
# 控制面交互：拉取 bundle / revocations
# -----------------------------

def _http_get_json(url: str, timeout: float = 2.0) -> Dict[str, Any]:
    """HTTP GET 并返回 JSON（失败抛异常）。"""
    r = requests.get(url, timeout=timeout)
    r.raise_for_status()
    return r.json()


def refresh_from_host(force: bool = False) -> None:
    """从 Host 拉取策略编译包与撤销列表。

    触发时机：
    - Proxy startup
    - /v1/admin/refresh 手动触发
    - scada_request 中检测到 bundle/revocations 为空

    Args:
        force: True 表示无条件刷新；False 表示仅在版本变化时更新
    """
    global bundle, revocations

    # 1) 拉取 Host health，用于比较版本
    h = _http_get_json(HOST_BASE.rstrip('/') + '/v1/health', timeout=2.0)
    pv = h.get('policy_version')
    rv = h.get('revocation_version')

    need_policy = force or (stats['policy_version'] != pv) or (bundle is None)
    need_rev = force or (stats['revocation_version'] != rv) or (revocations is None)

    if need_policy:
        raw = _http_get_json(HOST_BASE.rstrip('/') + '/v1/policy-bundle', timeout=4.0)
        bundle = CompiledBundle(**raw)
        stats['policy_version'] = bundle.policy_version

        # 策略更新后：判决缓存应失效（避免使用旧版本结果）
        decision_cache.clear()

    if need_rev:
        raw = _http_get_json(HOST_BASE.rstrip('/') + '/v1/revocations', timeout=2.0)
        revocations = RevocationList(**raw)
        stats['revocation_version'] = revocations.version

        # 撤销更新后：判决缓存同样需要失效（撤销优先）
        decision_cache.clear()

    if need_policy or need_rev:
        stats['refresh_cnt'] += 1


# -----------------------------
# 快速拒绝：撤销检查
# -----------------------------

def check_revocation(req: ScadaRequest) -> Tuple[bool, str]:
    """检查请求是否命中撤销列表。

    Returns:
        (is_revoked, reason)
    """
    if revocations is None:
        return False, ''

    for item in revocations.items:
        # 1) 撤销主体
        if item.type == 'subject' and item.value == req.subject_id:
            return True, f'主体已撤销: {item.reason or item.value}'

        # 2) 撤销资源（精确匹配；可扩展为 pattern）
        if item.type == 'object' and item.value == req.object_id:
            return True, f'资源已撤销: {item.reason or item.value}'

        # 3) 撤销 token：直接匹配 token 字符串
        if item.type == 'token' and req.token and item.value == req.token:
            return True, f'token 已撤销: {item.reason or "revoked"}'

    return False, ''


# -----------------------------
# 属性获取：上下文快照（带缓存）
# -----------------------------

def fetch_ctx_snapshot(req: ScadaRequest) -> Tuple[Optional[Dict[str, Any]], float]:
    """从缓存或 Host 获取上下文快照。

    Args:
        req: ScadaRequest

    Returns:
        (snapshot_dict_or_none, latency_ms)

    说明：
    - 若 Host 不可达且 DENY_ON_ATTR_MISS=True，则返回 None（保守拒绝）
    - 若 DENY_ON_ATTR_MISS=False，则返回一个空快照（用于可用性实验）
    """
    key = f'{req.subject_id}||{req.object_id}'

    # 1) 优先使用缓存
    cached = attr_cache.get(key)
    if cached is not None:
        stats['attr_cache_hit'] += 1
        return cached, 0.0
    stats['attr_cache_miss'] += 1

    # 2) 缓存未命中：访问 Host/AA
    t0 = mono_ns()
    try:
        url = HOST_BASE.rstrip('/') + '/v1/attributes/snapshot'
        snap = _http_get_json(url + f'?subject_id={req.subject_id}&object_id={req.object_id}', timeout=2.0)
    except Exception:
        # Host 不可达：按配置决定是拒绝还是降级
        if DENY_ON_ATTR_MISS:
            return None, (mono_ns() - t0) / 1e6
        snap = {
            'version': 0,
            'ts_unix_ms': unix_ms(),
            'ttl_ms': int(ATTR_CACHE_TTL_SEC * 1000),
            'subject_attrs': {},
            'object_attrs': {},
            'env_attrs': {},
            'sess_attrs': {},
        }

    t1 = mono_ns()
    latency_ms = (t1 - t0) / 1e6

    # 3) 按快照 TTL 写入缓存（但不超过全局 ATTR_CACHE_TTL_SEC）
    ttl_ms = int(snap.get('ttl_ms', int(ATTR_CACHE_TTL_SEC * 1000)))
    ttl_sec = min(ATTR_CACHE_TTL_SEC, max(0.001, ttl_ms / 1000.0))
    attr_cache.put(key, snap, ttl_sec=ttl_sec)

    return snap, latency_ms


# -----------------------------
# RBAC 基线：粗粒度快速过滤
# -----------------------------

def rbac_baseline_allow(req: ScadaRequest, ctx: Dict[str, Any]) -> bool:
    """RBAC 基线检查（简化版）。

    该检查的研究意义：
    - 体现“RBAC+ABAC 混合”的分层结构；
    - 在实验中可对比“仅 ABAC”与“RBAC 先过滤”的性能差异。

    当前规则（可按论文需要调整）：
    - operator: read/write
    - engineer: read/write/admin
    - vendor: read
    """
    sub = ctx.get('subject_attrs', {})
    role = sub.get('sub.role', 'unknown')

    if role == 'engineer':
        return req.op in ('read', 'write', 'admin')
    if role == 'operator':
        return req.op in ('read', 'write')
    if role == 'vendor':
        return req.op == 'read'
    return False


# -----------------------------
# token 注入：会话属性（sess.*）
# -----------------------------

def apply_token_to_ctx(req: ScadaRequest, ctx: Dict[str, Any]) -> None:
    """验证 token 并将结果注入 sess_attrs。

    注入字段：
    - sess.token_valid: bool
    - sess.token_exp_ms: int（可选）
    - sess.token_sub / sess.token_obj: 载荷绑定信息（可选）

    绑定检查：
    - payload['sub'] 必须与 req.subject_id 一致
    - payload['obj'] 必须与 req.object_id 一致（或可改为 prefix）
    """
    sess = ctx.setdefault('sess_attrs', {})
    sess['sess.token_valid'] = False

    if not req.token:
        return

    ok, payload = verify_token(req.token, HMAC_SECRET)
    if not ok:
        # token 无效或过期：保持 token_valid=False
        return

    # 绑定校验：防止 token 被其他主体/资源滥用
    if payload.get('sub') != req.subject_id:
        return
    if payload.get('obj') != req.object_id:
        return

    sess['sess.token_valid'] = True
    if 'exp_ms' in payload:
        sess['sess.token_exp_ms'] = int(payload['exp_ms'])
    sess['sess.token_sub'] = payload.get('sub')
    sess['sess.token_obj'] = payload.get('obj')


def flatten_ctx(ctx: Dict[str, Any]) -> Dict[str, Any]:
    """将上下文字典扁平化为单层 dict，供字节码执行。

    约定：subject_attrs/object_attrs/env_attrs/sess_attrs 内部的 key 已是
    形如 sub.xxx / obj.xxx / env.xxx / sess.xxx 的扁平键。
    """
    flat: Dict[str, Any] = {}
    for part in ('subject_attrs', 'object_attrs', 'env_attrs', 'sess_attrs'):
        attrs = ctx.get(part, {}) or {}
        flat.update(attrs)
    return flat


# -----------------------------
# 生命周期：startup 拉取控制面数据
# -----------------------------

@app.on_event('startup')
def _startup() -> None:
    """FastAPI startup 钩子：启动时尽力从 Host 拉取策略与撤销列表。"""
    try:
        refresh_from_host(force=True)
    except Exception:
        # 启动阶段 Host 不可达不立即失败，便于做可用性实验；
        # scada_request 会在需要时再次尝试 refresh。
        pass


# -----------------------------
# API：健康与管理接口
# -----------------------------

@app.get('/v1/health')
def health() -> Dict[str, Any]:
    """Proxy 健康检查 + 关键统计。"""
    return {
        'ok': True,
        'policy_version': stats['policy_version'],
        'revocation_version': stats['revocation_version'],
        'attr_cache_size': len(attr_cache),
        'decision_cache_size': len(decision_cache),
        **stats,
    }


@app.post('/v1/admin/refresh')
def admin_refresh() -> Dict[str, Any]:
    """手动刷新控制面数据（实验中用于触发策略更新生效）。"""
    refresh_from_host(force=True)
    return {'ok': True, 'policy_version': stats['policy_version'], 'revocation_version': stats['revocation_version']}


@app.get('/v1/admin/state')
def admin_state() -> Dict[str, Any]:
    """返回健康信息（兼容旧脚本）。"""
    return health()


# -----------------------------
# 核心 API：Terminal -> Proxy 请求入口
# -----------------------------

@app.post('/v1/scada/req')
def scada_req(req: ScadaRequest) -> Dict[str, Any]:
    """处理一次 SCADA 请求的完整流水线。

    Pipeline（关键步骤）：
    0) 确保 bundle/revocations 就绪
    1) Fast Deny：撤销检查（主体/token/资源）
    2) 获取 ctx snapshot（缓存/Host）
    3) RBAC baseline（粗粒度）
    4) token 注入 sess 属性
    5) PolicyEval（ABAC，deny-overrides）
    6) 若 Permit：转发 PLC 并返回 plc_result
    7) 写入判决缓存与性能指标字段
    """
    global bundle, revocations

    # 若控制面数据未就绪，尝试刷新
    if bundle is None or revocations is None:
        refresh_from_host(force=True)

    t_start = mono_ns()

    # 1) 撤销优先：最便宜的拒绝路径
    revoked, rev_reason = check_revocation(req)
    if revoked:
        t_end = mono_ns()
        resp = ScadaResponse(
            request_id=req.request_id,
            decision='Deny',
            reason=rev_reason,
            obligations=[],
            plc_result=None,
            proxy_dur_ns=(t_end - t_start),
        )
        return resp.model_dump()

    # 2) 获取上下文快照（含缓存）
    ctx, _ctx_latency_ms = fetch_ctx_snapshot(req)
    if ctx is None:
        # Host 不可达且配置为拒绝：直接 Deny
        t_end = mono_ns()
        resp = ScadaResponse(
            request_id=req.request_id,
            decision='Deny',
            reason='属性缺失/不可达（DENY_ON_ATTR_MISS）',
            obligations=[],
            plc_result=None,
            proxy_dur_ns=(t_end - t_start),
        )
        return resp.model_dump()

    # 3) token 注入（会话属性）
    apply_token_to_ctx(req, ctx)

    # 4) RBAC 基线过滤
    if not rbac_baseline_allow(req, ctx):
        t_end = mono_ns()
        resp = ScadaResponse(
            request_id=req.request_id,
            decision='Deny',
            reason='RBAC 基线拒绝',
            obligations=[],
            plc_result=None,
            proxy_dur_ns=(t_end - t_start),
        )
        return resp.model_dump()

    # 5) 判决缓存 key：绑定策略/撤销版本 + ctx.version + 请求关键字段
    ctx_ver = int(ctx.get('version', 0))
    cache_key = f"pv={bundle.policy_version}|rv={revocations.version}|cv={ctx_ver}|sid={req.subject_id}|oid={req.object_id}|op={req.op}|tok={bool(req.token)}"

    cached = decision_cache.get(cache_key)
    if cached is not None:
        stats['decision_cache_hit'] += 1
        # 从缓存恢复 decision/obligations/reason
        eff, obls, reason = cached
    else:
        stats['decision_cache_miss'] += 1

        # 6) ABAC 在线求值（deny-overrides）
        flat = flatten_ctx(ctx)
        eff, obls, reason, _matched = evaluate_policies(bundle, req.op, req.object_id, flat)

        # 写入缓存（短 TTL，避免长时间使用旧 ctx）
        decision_cache.put(cache_key, (eff, obls, reason), ttl_sec=0.5)

    # 7) 若允许：转发 PLC
    if eff == 'Permit':
        t_before_plc = mono_ns()
        plc_url = PLC_BASE.rstrip('/') + '/v1/plc/execute'
        plc_r = requests.post(plc_url, json=req.model_dump(), timeout=3.0)
        plc_r.raise_for_status()
        plc_data = plc_r.json()
        t_after_plc = mono_ns()

        # plc_dur_ns 由 PLC 返回；proxy 也记录从发送到收到的 wall duration
        plc_dur_ns = int(plc_data.get('plc_dur_ns', t_after_plc - t_before_plc))

        t_end = mono_ns()
        resp = ScadaResponse(
            request_id=req.request_id,
            decision='Permit',
            reason=reason,
            obligations=obls,
            plc_result=plc_data,
            proxy_dur_ns=(t_end - t_start),
            plc_dur_ns=plc_dur_ns,
            # 网络残差：e2e 在 Terminal 侧计算；这里给出“代理视角残差”用于诊断
            net_residual_ns=max(0, int((t_end - t_start) - plc_dur_ns)),
        )
        return resp.model_dump()

    # 8) 拒绝路径：不访问 PLC
    t_end = mono_ns()
    resp = ScadaResponse(
        request_id=req.request_id,
        decision='Deny',
        reason=reason,
        obligations=obls,
        plc_result=None,
        proxy_dur_ns=(t_end - t_start),
    )
    return resp.model_dump()


# -----------------------------
# CLI 入口
# -----------------------------

def main() -> None:
    """CLI 入口：启动 Proxy/PEP 服务，并注入 Host/PLC 地址与缓存参数。"""
    global HOST_BASE, PLC_BASE, ATTR_CACHE_TTL_SEC, DECISION_CACHE_SIZE, DENY_ON_ATTR_MISS, HMAC_SECRET

    parser = argparse.ArgumentParser()
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=18050)
    parser.add_argument('--host-base', default=HOST_BASE)
    parser.add_argument('--plc-base', default=PLC_BASE)
    parser.add_argument('--attr-ttl-sec', type=float, default=ATTR_CACHE_TTL_SEC)
    parser.add_argument('--decision-cache-size', type=int, default=DECISION_CACHE_SIZE)
    parser.add_argument('--deny-on-attr-miss', type=int, default=int(DENY_ON_ATTR_MISS))
    parser.add_argument('--hmac-secret', default=HMAC_SECRET)
    args = parser.parse_args()

    HOST_BASE = args.host_base
    PLC_BASE = args.plc_base
    ATTR_CACHE_TTL_SEC = float(args.attr_ttl_sec)
    DECISION_CACHE_SIZE = int(args.decision_cache_size)
    DENY_ON_ATTR_MISS = bool(args.deny_on_attr_miss)
    HMAC_SECRET = args.hmac_secret

    import uvicorn
    uvicorn.run('proxy.app:app', host=args.host, port=args.port, reload=False)


if __name__ == '__main__':
    main()
