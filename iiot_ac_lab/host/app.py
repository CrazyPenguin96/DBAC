"""host.app
=============

Host 节点（Ubuntu VM 上部署）
-----------------------------

本模块将 PAP/PDP/AA（策略管理/策略决策/属性服务）合并实现为一个 FastAPI 服务，
目的是降低原型工程复杂度、提升实验可复现性。其角色对应论文中的“控制面”。

在你的实验拓扑中：
- Host 运行在 Ubuntu VM；
- Proxy/PEP（Docker）通过 HTTP 拉取策略编译包、撤销列表、上下文快照；
- Terminal 侧不直接访问 Host（避免引入额外控制面依赖），只与 Proxy 通信。

主要职责：
1) RBAC 用户-角色配置（简化版）
2) ABAC 策略 CRUD + 编译（PolicyCompile）+ 冲突检测（ConflictCheck）
3) 编译包分发（policy bundle）
4) 上下文快照服务（AA：Attribute Authority）
5) 撤销列表管理（版本化）
6) 工单/JIT token 签发（HMAC 简化实现）

持久化策略：
- 所有状态写入 DATA_DIR 下的 JSON 文件，便于实验中断后恢复；
- policy_bundle 编译结果也会落盘，Proxy 重启后可快速拉取一致版本。

注意：
- 本原型不实现生产级认证、TLS、密钥轮换、审计合规等特性；
- 研究目的是验证访问控制模型与指标体系，而非交付生产系统。
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from common.models import Policy, CompiledBundle, RevocationItem, RevocationList, ContextSnapshot
from common.utils import unix_ms, sign_token
from host.policy_engine.compiler import compile_policies
from host.policy_engine.conflict import conflict_check

# -----------------------------
# FastAPI 应用
# -----------------------------
app = FastAPI(title='IIoT Host (PAP/PDP/AA)', version='0.2')

# -----------------------------
# 运行参数（可通过 main() 的 CLI 覆盖）
# -----------------------------
DATA_DIR = './data'          # 状态落盘目录
HMAC_SECRET = 'dev-secret'   # token 签名密钥（实验用）

# -----------------------------
# 内存态全局状态（启动时 load_state，修改后 save_state）
# -----------------------------
rbac_users: Dict[str, List[str]] = {}           # subject_id -> roles[]
policies: Dict[str, Policy] = {}                # policy_id -> Policy
policy_version: int = 1                         # 策略版本号（更新/编译会递增）
compiled_bundle: Optional[CompiledBundle] = None  # 编译后的策略包

revocation_version: int = 1                     # 撤销列表版本
revocations: List[RevocationItem] = []          # 撤销条目列表

ctx_version: int = 1                            # 上下文版本（用于快照更新）
ctx_store: Dict[str, Dict[str, Any]] = {}       # (subject||object) -> snapshot dict


# -----------------------------
# 状态文件读写
# -----------------------------

def _path(name: str) -> str:
    """拼接 DATA_DIR 下的文件路径。"""
    return os.path.join(DATA_DIR, name)


def load_state() -> None:
    """从磁盘加载状态到内存。

    该函数在 FastAPI startup 时被调用。若文件不存在则保持默认空状态。
    """
    global rbac_users, policies, policy_version, compiled_bundle
    global revocation_version, revocations, ctx_version, ctx_store

    os.makedirs(DATA_DIR, exist_ok=True)

    # 1) RBAC 用户角色
    if os.path.exists(_path('rbac_users.json')):
        rbac_users = json.load(open(_path('rbac_users.json'), 'r', encoding='utf-8'))

    # 2) ABAC 策略集合
    if os.path.exists(_path('policies.json')):
        raw = json.load(open(_path('policies.json'), 'r', encoding='utf-8'))
        policies = {p['id']: Policy(**p) for p in raw}

    # 3) meta（版本号）
    if os.path.exists(_path('meta.json')):
        meta = json.load(open(_path('meta.json'), 'r', encoding='utf-8'))
        policy_version = int(meta.get('policy_version', 1))
        revocation_version = int(meta.get('revocation_version', 1))
        ctx_version = int(meta.get('ctx_version', 1))

    # 4) 撤销列表
    if os.path.exists(_path('revocations.json')):
        raw = json.load(open(_path('revocations.json'), 'r', encoding='utf-8'))
        revocations = [RevocationItem(**x) for x in raw]

    # 5) 上下文快照存储
    if os.path.exists(_path('ctx_store.json')):
        ctx_store = json.load(open(_path('ctx_store.json'), 'r', encoding='utf-8'))

    # 6) 编译包（可选）
    if os.path.exists(_path('policy_bundle.json')):
        raw = json.load(open(_path('policy_bundle.json'), 'r', encoding='utf-8'))
        compiled_bundle = CompiledBundle(**raw)


def save_state() -> None:
    """将当前内存态写入磁盘（JSON）。

    实验环境中追求可理解与可追溯，因此采用可读 JSON（带缩进）。
    生产环境可替换为数据库或带事务的 KV 存储。
    """
    os.makedirs(DATA_DIR, exist_ok=True)

    json.dump(rbac_users, open(_path('rbac_users.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    json.dump([p.model_dump() for p in policies.values()], open(_path('policies.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    json.dump([x.model_dump() for x in revocations], open(_path('revocations.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    json.dump(ctx_store, open(_path('ctx_store.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)

    meta = {
        'policy_version': policy_version,
        'revocation_version': revocation_version,
        'ctx_version': ctx_version,
    }
    json.dump(meta, open(_path('meta.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)

    if compiled_bundle is not None:
        json.dump(compiled_bundle.model_dump(), open(_path('policy_bundle.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)


# -----------------------------
# 启动事件：加载状态与写入默认数据
# -----------------------------

@app.on_event('startup')
def _startup() -> None:
    """服务启动时执行：加载状态；若首次启动则注入默认策略与上下文。"""
    load_state()
    if not policies:
        _seed_defaults()
        save_state()


def _seed_defaults() -> None:
    """写入默认 RBAC 与 ABAC 示例策略，便于开箱即用。

    这些示例用于论文实验的最小可行场景：
    - read 允许（line1）
    - 高告警时禁止 write（deny-overrides 示例）
    - 供应商仅在工单 token 下允许写入（JIT 示例）
    """
    global rbac_users, policies, policy_version, compiled_bundle, ctx_version

    # --- RBAC：主体 -> 角色 ---
    rbac_users.update({
        'op_1': ['operator'],
        'eng_1': ['engineer'],
        'vendor_1': ['vendor'],
    })

    # --- ABAC：策略集合 ---
    default_policies = [
        # 允许 line1 读取（无条件）
        Policy(
            id='p_allow_read_line1',
            effect='Permit',
            target={'op': 'read', 'object': '/plant1/line1/*'},
            cond={'true': True},
            obligations=['audit:basic'],
            priority=1,
        ),
        # 高告警时禁止写入（体现 Deny-overrides）
        Policy(
            id='p_deny_write_on_high_alarm',
            effect='Deny',
            target={'op': 'write', 'object': '/plant1/line1/*'},
            cond={'eq': {'k': 'env.alarm_level', 'v': 2}},
            obligations=['audit:full'],
            priority=10,
        ),
        # 供应商在持有 token 的情况下允许写入（工单/JIT）
        Policy(
            id='p_allow_vendor_write_with_token',
            effect='Permit',
            target={'op': 'write', 'object': '/plant1/line1/*'},
            cond={'and': [
                {'in': {'k': 'sub.role', 'vs': ['vendor']}},
                {'eq': {'k': 'sess.token_valid', 'v': True}},
            ]},
            obligations=['audit:full', 'rate_limit:write:5rps'],
            priority=5,
        ),
    ]

    policies = {p.id: p for p in default_policies}
    policy_version = 1
    compiled_bundle = compile_policies(list(policies.values()), policy_version)

    # --- 默认上下文：为若干 (subject, object) 填充快照 ---
    ctx_version = 1
    for sid in ['op_1', 'eng_1', 'vendor_1']:
        for oid in ['/plant1/line1/plc1/pointA', '/plant1/line1/plc1/pointB']:
            ctx_store[f'{sid}||{oid}'] = {
                'version': ctx_version,
                'ts_unix_ms': unix_ms(),
                'ttl_ms': 2000,  # 2s TTL（可在实验中调参）
                'subject_attrs': {
                    'sub.id': sid,
                    'sub.role': (rbac_users.get(sid) or ['unknown'])[0],
                },
                'object_attrs': {
                    'obj.id': oid,
                    'obj.zone': 'line1',
                },
                'env_attrs': {
                    'env.alarm_level': 0,
                    'env.shift': 'day',
                },
                'sess_attrs': {},
            }


# -----------------------------
# API：健康检查
# -----------------------------

@app.get('/v1/health')
def health() -> Dict[str, Any]:
    """健康检查接口（用于部署验证与实验脚本等待就绪）。"""
    return {
        'ok': True,
        'policy_version': policy_version,
        'revocation_version': revocation_version,
        'ctx_version': ctx_version,
    }


# -----------------------------
# API：RBAC 用户管理
# -----------------------------

class UserRoles(BaseModel):
    """RBAC 用户角色写入请求体。"""
    roles: List[str]


@app.get('/v1/rbac/users/{subject_id}')
def get_user(subject_id: str) -> Dict[str, Any]:
    """查询某 subject 的角色集合。"""
    return {'subject_id': subject_id, 'roles': rbac_users.get(subject_id, [])}


@app.put('/v1/rbac/users/{subject_id}')
def put_user(subject_id: str, body: UserRoles) -> Dict[str, Any]:
    """更新某 subject 的角色集合。"""
    rbac_users[subject_id] = body.roles
    save_state()
    return {'ok': True}


# -----------------------------
# API：ABAC 策略管理与编译
# -----------------------------

@app.get('/v1/policies')
def get_policies() -> Dict[str, Any]:
    """获取所有策略（未编译）。"""
    return {'policy_version': policy_version, 'policies': [p.model_dump() for p in policies.values()]}


@app.put('/v1/policies')
def put_policies(body: List[Policy]) -> Dict[str, Any]:
    """覆盖写入策略集合（替换全部）。"""
    global policies
    policies = {p.id: p for p in body}
    save_state()
    return {'ok': True, 'count': len(policies)}


@app.post('/v1/policies/compile')
def compile_endpoint() -> Dict[str, Any]:
    """编译策略并执行冲突检测。

    输出包括：
    - policy_version（编译后的新版本）
    - conflicts：冲突对列表（治理提示）
    """
    global policy_version, compiled_bundle

    # 1) 冲突检测（使用保守算法）
    conf = conflict_check(list(policies.values()))

    # 2) 版本号递增并重新编译
    policy_version += 1
    compiled_bundle = compile_policies(list(policies.values()), policy_version)

    save_state()
    return {'ok': True, 'policy_version': policy_version, 'conflicts': conf}


@app.get('/v1/policy-bundle')
def get_bundle() -> Dict[str, Any]:
    """下发编译包（Proxy 启动/刷新时调用）。"""
    if compiled_bundle is None:
        raise HTTPException(status_code=400, detail='策略尚未编译')
    return compiled_bundle.model_dump()


# -----------------------------
# API：撤销列表
# -----------------------------

class RevocationAdd(BaseModel):
    """新增撤销条目请求体。"""
    items: List[RevocationItem]


@app.get('/v1/revocations')
def get_revocations() -> Dict[str, Any]:
    """获取撤销列表（版本化）。"""
    return RevocationList(version=revocation_version, items=revocations).model_dump()


@app.post('/v1/revocations')
def add_revocations(body: RevocationAdd) -> Dict[str, Any]:
    """追加撤销条目，并递增版本号。"""
    global revocation_version

    revocations.extend(body.items)
    revocation_version += 1
    save_state()
    return {'ok': True, 'revocation_version': revocation_version}


# -----------------------------
# API：上下文快照（AA）
# -----------------------------

@app.post('/v1/attributes/snapshot')
def upsert_snapshot(body: Dict[str, Any]) -> Dict[str, Any]:
    """写入/更新某个 (subject, object) 的上下文快照。

    body 需要至少包含：
    - subject_id
    - object_id
    - snapshot（可选，若不提供则使用默认模板）

    该接口用于：
    - 实验中模拟工况变化（env.alarm_level、shift 等）
    - 注入属性源延迟/异常（可在 Host 侧实现）
    """
    global ctx_version

    subject_id = body.get('subject_id')
    object_id = body.get('object_id')
    snapshot = body.get('snapshot')

    if not subject_id or not object_id:
        raise HTTPException(status_code=400, detail='缺少 subject_id/object_id')

    # 若未提供 snapshot，则在原有基础上更新 ts/version
    if snapshot is None:
        key = f'{subject_id}||{object_id}'
        snapshot = ctx_store.get(key, None)
        if snapshot is None:
            snapshot = {
                'version': ctx_version,
                'ts_unix_ms': unix_ms(),
                'ttl_ms': 2000,
                'subject_attrs': {},
                'object_attrs': {},
                'env_attrs': {},
                'sess_attrs': {},
            }

    ctx_version += 1
    snapshot['version'] = ctx_version
    snapshot['ts_unix_ms'] = unix_ms()
    ctx_store[f'{subject_id}||{object_id}'] = snapshot

    save_state()
    return {'ok': True, 'ctx_version': ctx_version}


@app.get('/v1/attributes/snapshot')
def get_snapshot(subject_id: str, object_id: str) -> Dict[str, Any]:
    """获取某个 (subject, object) 的上下文快照。"""
    key = f'{subject_id}||{object_id}'
    snap = ctx_store.get(key)
    if not snap:
        raise HTTPException(status_code=404, detail='未找到快照')
    return ContextSnapshot(**snap).model_dump()


# -----------------------------
# API：签发工单/JIT token
# -----------------------------

class TokenReq(BaseModel):
    """token 签发请求体。"""
    subject_id: str
    object_id: str
    ttl_ms: int = 60_000  # 默认 60s


@app.post('/v1/jit/token')
def issue_token(body: TokenReq) -> Dict[str, Any]:
    """签发 token（HMAC）。

    生产系统中 token 可能由工单系统/身份系统签发。本原型在 Host 侧生成 token，
    由 Terminal 在请求中携带，Proxy 验证后注入 sess 属性。

    Returns:
        {'token': ..., 'exp_ms': ..., 'payload': {...}}
    """
    exp_ms = unix_ms() + int(body.ttl_ms)

    payload = {
        'sub': body.subject_id,
        'obj': body.object_id,
        'exp_ms': exp_ms,
        # 可扩展：工单号、审批人、风险等级等
    }

    token = sign_token(payload, HMAC_SECRET)
    return {'token': token, 'exp_ms': exp_ms, 'payload': payload}


# -----------------------------
# CLI 入口
# -----------------------------

def main() -> None:
    """CLI 入口：启动 Host FastAPI 服务，并配置 data-dir 与 HMAC 密钥。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=18000)
    parser.add_argument('--data-dir', default='./data')
    parser.add_argument('--hmac-secret', default='dev-secret')
    args = parser.parse_args()

    # 写回模块级全局参数，供 API 使用
    global DATA_DIR, HMAC_SECRET
    DATA_DIR = args.data_dir
    HMAC_SECRET = args.hmac_secret

    import uvicorn
    uvicorn.run('host.app:app', host=args.host, port=args.port, reload=False)


if __name__ == '__main__':
    main()
