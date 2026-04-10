"""host.policy_engine.evaluator
=================================

PolicyEval：在线求值核心（Proxy/PEP 会调用该逻辑）

决策组合语义：Deny-overrides
- 先检查所有 Deny 策略：只要命中任意 Deny 即拒绝（撤销优先的思想一致）
- 若没有 Deny 命中，则评估 Permit 策略，收集 obligations
- 若命中任意 Permit，则 Permit 并返回 obligations；否则默认 Deny（最小特权）

输入：
- CompiledBundle（包含 index、bytecode、policies）
- subject/object/env/sess 扁平化上下文 flat_ctx
- 请求 (op, object_id)

输出：
- (effect, obligations, reason, matched_policy_ids)

该模块是论文中“策略算法”部分最直接可验证的实现点：
- 通过实验可观察到 deny-overrides 对误放行（FAR）的抑制效果
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from common.models import CompiledBundle, DecisionEffect
from common.utils import match_object
from host.policy_engine.bytecode import exec_bytecode


def evaluate_policies(
    bundle: CompiledBundle,
    op: str,
    object_id: str,
    flat_ctx: Dict[str, Any],
) -> Tuple[DecisionEffect, List[str], str, List[str]]:
    """对一次访问请求执行策略评估。

    Args:
        bundle: Host 下发的编译包
        op: 动作类型（read/write/admin）
        object_id: 资源路径
        flat_ctx: 扁平化上下文（sub/obj/env/sess 合并后的字典）

    Returns:
        (effect, obligations, reason, matched_ids)
    """
    # 1) 候选策略集合：先按 op 查索引，若没有则按 '*'（可选）
    cand_ids = bundle.index.get(op, []) + bundle.index.get('*', [])

    matched: List[str] = []      # 命中的策略 ID（用于审计与解释）
    obligations: List[str] = []  # 义务集合（允许策略可携带）

    # 2) Deny-overrides：优先评估拒绝策略
    for pid in cand_ids:
        p = bundle.policies[pid]

        # 仅处理 Deny 策略
        if p.effect != 'Deny':
            continue

        # object pattern 匹配失败则跳过（降低求值开销）
        if not match_object(p.target.get('object', ''), object_id):
            continue

        # 执行字节码：若条件成立，则命中拒绝
        if exec_bytecode(bundle.bytecode[pid], flat_ctx):
            matched.append(pid)
            return 'Deny', [], f'命中拒绝策略 {pid}', matched

    # 3) 若未命中 Deny，则评估 Permit 策略并收集 obligations
    for pid in cand_ids:
        p = bundle.policies[pid]

        if p.effect != 'Permit':
            continue
        if not match_object(p.target.get('object', ''), object_id):
            continue

        if exec_bytecode(bundle.bytecode[pid], flat_ctx):
            matched.append(pid)
            obligations.extend(p.obligations or [])

    # 4) 默认拒绝：未命中任何 Permit
    if obligations:
        # 去重 obligations，便于 Terminal/Proxy 执行义务流水线
        return 'Permit', sorted(set(obligations)), f"命中允许策略 {','.join(matched)}", matched

    return 'Deny', [], '未命中允许策略（默认拒绝）', matched
