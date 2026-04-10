"""host.policy_engine.compiler
================================

PolicyCompile：策略编译与索引生成（Host 侧离线执行）

目标：
- 将策略 cond 规范化并编译为字节码，降低 Proxy/PEP 在线求值开销；
- 生成倒排索引 index（按 op 分桶），加速候选策略检索；
- 生成依赖图 deps（policy_id -> 属性键），为后续缓存失效与治理分析提供依据。

在论文中，该模块对应“策略语言与算法”贡献中的：
- 条件规范化（Normalization）
- 编译优化（字节码 + 短路）
- 索引生成（Indexing）
"""

from __future__ import annotations

from typing import Dict, List

from common.models import Policy, CompiledBundle
from host.policy_engine.dsl import normalize, collect_deps
from host.policy_engine.bytecode import compile_cond_to_bytecode


def compile_policies(policies: List[Policy], policy_version: int) -> CompiledBundle:
    """编译一组策略并生成 CompiledBundle。

    Args:
        policies: Policy 列表（通常来自 PAP 存储）
        policy_version: 当前策略版本号（每次更新+1）

    Returns:
        CompiledBundle: 可下发到 Proxy 的编译包
    """
    # index: op -> [policy_id,...]
    index: Dict[str, List[str]] = {}

    # bytecode: policy_id -> 指令序列
    bytecode: Dict[str, List[Dict]] = {}

    # deps: policy_id -> 依赖的属性键列表
    deps: Dict[str, List[str]] = {}

    # policies map：方便 Proxy 用 policy_id 取策略元数据（effect/obligations/target）
    pol_map: Dict[str, Policy] = {}

    for p in policies:
        # 1) 存储原始策略元数据
        pol_map[p.id] = p

        # 2) 生成 op 索引：先按 op 分桶，运行时再做 object 匹配
        op = str(p.target.get('op', '*'))
        index.setdefault(op, []).append(p.id)

        # 3) cond 规范化：消除冗余结构并做常量折叠
        norm = normalize(p.cond)

        # 4) cond 编译为字节码：短路求值，减少在线开销
        bytecode[p.id] = compile_cond_to_bytecode(norm)

        # 5) 提取依赖属性键：用于缓存失效/治理分析
        deps[p.id] = collect_deps(norm)

    return CompiledBundle(
        policy_version=policy_version,
        index=index,
        bytecode=bytecode,
        deps=deps,
        policies=pol_map,
    )
