"""common.models
==================

本文件定义全系统共享的数据结构（Pydantic Models），用于：

- 在 Terminal / Proxy / PLC / Host 间传递统一请求/响应；
- 表达 RBAC 用户角色、ABAC 策略、编译产物（字节码、索引、依赖）；
- 表达上下文快照（Context Snapshot）与撤销列表（Revocation List）；
- 保证接口层输入输出具备明确的 schema，从而便于论文中描述 API 契约。

在原型系统中，Pydantic 的价值主要体现在：
- 字段校验（避免实验中因为脏数据导致不可解释的错误）
- 自带 JSON 序列化 / 反序列化
- Field 描述可直接用于生成接口文档
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Literal
from pydantic import BaseModel, Field

# -----------------------------
# 基本类型别名（提升可读性）
# -----------------------------

DecisionEffect = Literal["Permit", "Deny"]  # 判决结果
ActionType = Literal["read", "write", "admin"]  # 工业语义动作（最小集合，可扩展）


# -----------------------------
# 1) Terminal -> Proxy：统一请求/响应
# -----------------------------

class ScadaRequest(BaseModel):
    """统一请求模型。

    该模型对应论文中 req = <sid, op, oid, meta, ctx> 的抽象，其中 ctx 由 Proxy 从 Host/AA 获取，
    Terminal 只负责提供 sid/op/oid 以及最小 meta。

    Fields:
        request_id: 全局唯一请求ID（Terminal 生成并透传）
        subject_id: 主体ID（人员/工程站/服务）
        object_id: 资源ID（设备/点位/参数）
        op: 动作类型（read/write/admin）
        meta: 最小语义元数据（用于模拟工业协议字段）
        token: 可选工单/JIT token，用于临时授权
        sent_ts_mono_ns: 可选，Terminal 发送时间戳（单调时钟），便于调试
    """

    request_id: str = Field(..., description="全局唯一请求ID，Terminal生成并透传")
    subject_id: str = Field(..., description="主体ID，例如 op_1 / eng_2 / vendor_1")
    object_id: str = Field(..., description="资源路径，例如 /plant1/line1/plc1/pointA")
    op: ActionType = Field(..., description="动作类型：read/write/admin")
    meta: Dict[str, Any] = Field(default_factory=dict, description="最小语义元数据，如寄存器、功能码等")
    token: Optional[str] = Field(default=None, description="可选：工单/JIT 临时令牌")
    sent_ts_mono_ns: Optional[int] = Field(default=None, description="Terminal侧发送时间戳（单调时钟）")


class ScadaResponse(BaseModel):
    """Proxy -> Terminal 的响应模型。

    Proxy 需要返回：
    - decision/reason/obligations：访问控制输出
    - plc_result：若允许，包含 PLC 真实业务响应
    - proxy_dur_ns/plc_dur_ns/net_residual_ns：用于论文实验的时延分解指标
    """

    request_id: str
    decision: DecisionEffect
    reason: str
    obligations: List[str] = Field(default_factory=list)
    plc_result: Optional[Dict[str, Any]] = None

    # --- 性能指标字段（纳秒）---
    proxy_dur_ns: Optional[int] = None
    plc_dur_ns: Optional[int] = None
    net_residual_ns: Optional[int] = None


# -----------------------------
# 2) Host/AA：上下文快照
# -----------------------------

class ContextSnapshot(BaseModel):
    """上下文快照（Context Snapshot）。

    对应 ABAC 中 subject/object/environment/session 属性集合。
    Proxy 每次决策可获取一份快照（带 TTL），并将 token 注入 sess_attrs 形成会话上下文。

    Fields:
        version: 快照版本号（用于缓存失效）
        ts_unix_ms: 快照生成时间（ms）
        ttl_ms: 快照有效期（ms）
        subject_attrs/object_attrs/env_attrs/sess_attrs: 属性字典
    """

    version: int
    ts_unix_ms: int
    ttl_ms: int
    subject_attrs: Dict[str, Any] = Field(default_factory=dict)
    object_attrs: Dict[str, Any] = Field(default_factory=dict)
    env_attrs: Dict[str, Any] = Field(default_factory=dict)
    sess_attrs: Dict[str, Any] = Field(default_factory=dict)


# -----------------------------
# 3) ABAC 策略与编译产物
# -----------------------------

class Policy(BaseModel):
    """ABAC 策略（DSL 为 JSON 结构）。

    Fields:
        id: 策略ID
        effect: Permit/Deny
        target: 目标（op/object pattern）
        cond: 条件（DSL JSON）
        obligations: 义务列表（审计、限速、二次确认等）
        priority: 优先级（数字越大越优先）
    """

    id: str
    effect: DecisionEffect
    target: Dict[str, Any]
    cond: Dict[str, Any] = Field(default_factory=dict)
    obligations: List[str] = Field(default_factory=list)
    priority: int = 0


class CompiledBundle(BaseModel):
    """策略编译产物（由 Host 下发到 Proxy）。

    为了边缘低时延，本原型在 Host 侧提前做：
    - cond 规范化（normalize）
    - cond 编译为字节码（bytecode）
    - 构建倒排索引（index）：按 op 分桶，运行时再做 object pattern 过滤
    - 依赖图（deps）：policy_id -> [attr_key,...]，用于增量失效/缓存设计

    Fields:
        policy_version: 策略版本号
        index: op -> [policy_id,...]
        bytecode: policy_id -> 指令序列
        deps: policy_id -> 依赖的属性键集合
        policies: policy_id -> Policy（原始策略元数据）
    """

    policy_version: int
    index: Dict[str, List[str]]
    bytecode: Dict[str, List[Dict[str, Any]]]
    deps: Dict[str, List[str]]
    policies: Dict[str, Policy]


# -----------------------------
# 4) 撤销列表（Revocation）
# -----------------------------

class RevocationItem(BaseModel):
    """撤销条目。

    type:
        - subject: 撤销某主体（例如人员账号被停用）
        - token: 撤销某工单/JIT token（例如工单提前关闭）
        - object: 撤销某资源（例如设备进入隔离模式）

    value:
        对应具体值（subject_id/token/object_id）
    """

    type: Literal["subject", "token", "object"]
    value: str
    reason: str = ""


class RevocationList(BaseModel):
    """撤销列表（版本化）。"""

    version: int
    items: List[RevocationItem] = Field(default_factory=list)
