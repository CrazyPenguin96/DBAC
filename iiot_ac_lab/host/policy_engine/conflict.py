"""host.policy_engine.conflict
================================

ConflictCheck：策略冲突检测（保守实现）

背景：
- 在工业现场，策略（尤其是 ABAC 条件）随着工况、工单、合规要求频繁演进；
- 若缺少冲突检测，容易出现“同一请求被 Permit 与 Deny 同时命中”的策略集不一致；
- 学术论文需要展示治理闭环能力：策略更新时能检测潜在风险并提示。

实现说明：
- 生产级冲突检测通常使用 SAT/SMT 求解（如 Z3）进行可满足性检查；
- 本原型实现一个“受限表达式”的保守检测，目的是支撑论文实验与展示，不追求完备性。

保守检测策略：
1) 仅对同 op 且 object pattern 可能相交的策略对做检测；
2) cond 必须可转为“AND of atoms”（原子谓词的合取），否则返回“可能冲突”；
3) 对每个属性键，检查原子约束的集合/区间交集是否为空：
   - eq：单值约束
   - in：集合约束
   - rng：区间约束
   若所有键的交集均非空，则认为“存在同时满足的上下文”，判定为冲突。

冲突定义（简化）：
- 两条策略在同一请求上可同时命中，且 effect 不同（Permit vs Deny）
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple, Optional

from common.models import Policy
from common.utils import match_object


def _flatten_conjunction(cond: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """将 cond 尝试展开为“原子谓词的合取”。

    支持：
    - {'and': [a,b,c]}
    - 单个原子谓词
    - 常量 true / false

    不支持的结构（返回 None）：
    - OR
    - NOT（除非在 normalize 后被消除）
    - 复杂嵌套

    Returns:
        list[atom]：atom 为 {'eq':...} / {'in':...} / {'rng':...} / {'true':True} / {'false':True}
        None：表示无法展开（保守判定为“可能冲突”）
    """
    if not cond:
        return [{'true': True}]

    if cond.get('true') is True or cond.get('false') is True:
        return [cond]

    # 合取：递归展开并拼接
    if 'and' in cond:
        atoms: List[Dict[str, Any]] = []
        for c in cond['and']:
            sub = _flatten_conjunction(c)
            if sub is None:
                return None
            atoms.extend(sub)
        return atoms

    # 原子谓词：直接返回
    if any(k in cond for k in ('eq', 'in', 'rng')):
        return [cond]

    # 不支持的结构
    return None


def _atoms_satisfiable(atoms: List[Dict[str, Any]]) -> bool:
    """判断一组原子谓词是否存在共同可满足的赋值（保守近似）。

    做法：
    - 对每个属性键 k 收集所有约束；
    - 将约束转换为“可取值集合/区间”并做交集；
    - 若任一键的交集为空，则不可满足。

    注意：
    - 该实现对离散与连续值采用统一的“集合/区间”近似；
    - 对未知类型/结构按“可满足”处理会导致漏报冲突；因此本实现偏向保守（宁可多报）。

    Returns:
        bool: True 表示“可能存在满足所有 atoms 的上下文”
    """
    # 若 atoms 中出现 false，则整体不可满足
    if any(a.get('false') is True for a in atoms):
        return False

    # constraints[k] 收集该键上的约束列表
    constraints: Dict[str, List[Dict[str, Any]]] = {}
    for a in atoms:
        for op in ('eq', 'in', 'rng'):
            if op in a:
                k = str(a[op].get('k'))
                constraints.setdefault(k, []).append({op: a[op]})

    # 逐键检查交集
    for k, cs in constraints.items():
        # 用三个变量表示该键的可能取值：
        # - allowed_set：离散集合约束（None 表示未限定）
        # - low/high：数值区间约束（None 表示未限定）
        allowed_set = None
        low = None
        high = None

        for c in cs:
            if 'eq' in c:
                v = c['eq'].get('v')
                # eq 等价于集合 {v}
                allowed_set = {v} if allowed_set is None else (allowed_set & {v})
            elif 'in' in c:
                vs = set(c['in'].get('vs', []))
                allowed_set = vs if allowed_set is None else (allowed_set & vs)
            elif 'rng' in c:
                l = c['rng'].get('l')
                u = c['rng'].get('u')
                # 区间交集：low=max(low,l), high=min(high,u)
                low = l if low is None else max(low, l)
                high = u if high is None else min(high, u)

        # 1) 如果集合约束为空，则不可满足
        if allowed_set is not None and len(allowed_set) == 0:
            return False

        # 2) 如果区间约束空，则不可满足
        if low is not None and high is not None and low > high:
            return False

        # 3) 若同时存在集合约束与区间约束，检查集合中是否存在值落入区间
        if allowed_set is not None and low is not None and high is not None:
            ok = any((v is not None) and (low <= v <= high) for v in allowed_set)
            if not ok:
                return False

    return True


def may_conflict(p1: Policy, p2: Policy) -> bool:
    """判断两条策略是否“可能冲突”。

    这里的“可能”是保守含义：在无法精确判断时也可能返回 True，
    以提示治理侧进一步人工审查。

    Steps:
    1) effect 相同则不构成冲突（Permit-Permit 或 Deny-Deny）
    2) op 不同则不冲突（此处 op 已按 bucket 分组，但保留检查）
    3) object pattern 无交集则不冲突（简化：互为前缀匹配近似）
    4) 展开 cond 为合取 atoms，若无法展开则保守返回 True
    5) atoms 组合可满足则判定冲突

    Returns:
        bool
    """
    # effect 相同无需考虑冲突
    if p1.effect == p2.effect:
        return False

    # op 不同：不同动作不会同时命中同一请求
    if p1.target.get('op') != p2.target.get('op'):
        return False

    # object pattern 交集检测（简化）：若两者互不匹配对方前缀，则认为无交集
    o1 = str(p1.target.get('object', ''))
    o2 = str(p2.target.get('object', ''))
    # 使用 match_object 近似判断“可能交集”
    if not (match_object(o1, o2.replace('*', '')) or match_object(o2, o1.replace('*', ''))):
        return False

    # 展开 cond
    a1 = _flatten_conjunction(p1.cond)
    a2 = _flatten_conjunction(p2.cond)

    # 无法展开：保守提示可能冲突
    if a1 is None or a2 is None:
        return True

    # 合并原子谓词，检查是否存在共同可满足
    return _atoms_satisfiable(a1 + a2)


def conflict_check(policies: List[Policy]) -> List[Tuple[str, str]]:
    """对策略集合做两两冲突检测。

    为控制复杂度，按 op 进行分桶，只在桶内做两两比较。

    Args:
        policies: 策略列表

    Returns:
        List[(policy_id_1, policy_id_2)]: 冲突对列表
    """
    buckets: Dict[str, List[Policy]] = {}

    # 1) 按 op 分桶
    for p in policies:
        buckets.setdefault(str(p.target.get('op', '*')), []).append(p)

    conflicts: List[Tuple[str, str]] = []

    # 2) 桶内两两比较
    for _op, ps in buckets.items():
        for i in range(len(ps)):
            for j in range(i + 1, len(ps)):
                if may_conflict(ps[i], ps[j]):
                    conflicts.append((ps[i].id, ps[j].id))

    return conflicts
