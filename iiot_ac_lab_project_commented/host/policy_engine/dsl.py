"""host.policy_engine.dsl
===========================

本文件定义 ABAC 条件表达式 DSL（JSON 版）的基本约束与工具函数。

在原型中，cond（condition）采用 JSON 结构表示，便于：
- 在论文中清晰描述（不依赖 XACML 等外部标准）
- 通过 REST API 直接传输/存储
- 在 Host 侧可进行规范化（normalize）与编译（bytecode）

支持的 cond 形式：

逻辑组合：
- {"and": [cond1, cond2, ...]}
- {"or":  [cond1, cond2, ...]}
- {"not": cond}

原子谓词：
- {"eq":  {"k": "env.alarm_level", "v": 2}}           # 相等
- {"in":  {"k": "sub.org", "vs": ["A", "B"]}}     # 集合包含
- {"rng": {"k": "env.temp", "l": 0, "u": 80}}       # 数值范围 [l,u]

常量：
- {"true": true}
- {"false": true}

属性键命名约定（用于 ctx 扁平化）：
- sub.*   主体属性
- obj.*   客体属性
- env.*   环境属性
- sess.*  会话属性（例如 token、工单、风险分等）
"""

from __future__ import annotations

from typing import Any, Dict, List


def collect_deps(cond: Dict[str, Any]) -> List[str]:
    """提取条件表达式依赖的属性键集合。

    该集合用于：
    - Host 侧生成依赖图 deps：policy_id -> [attr_key,...]
    - Proxy 侧在实现“增量缓存失效”时，能快速定位受某属性变化影响的策略

    Args:
        cond: DSL 条件表达式（dict）

    Returns:
        List[str]: 去重后的属性键列表（排序后返回，便于稳定比较）
    """
    deps = set()

    def walk(node: Dict[str, Any]) -> None:
        """递归遍历 AST，将原子谓词的键加入 deps。"""
        if not node:
            return

        # 逻辑节点：递归遍历子节点
        if 'and' in node:
            for c in node['and']:
                walk(c)
            return
        if 'or' in node:
            for c in node['or']:
                walk(c)
            return
        if 'not' in node:
            walk(node['not'])
            return

        # 原子谓词：提取 k 字段
        for op in ('eq', 'in', 'rng'):
            if op in node:
                k = node[op].get('k')
                if k:
                    deps.add(str(k))
                return

        # 常量 true/false：不依赖任何属性

    walk(cond)
    return sorted(deps)


def normalize(cond: Dict[str, Any]) -> Dict[str, Any]:
    """对条件表达式做规范化（Normalization）。

    规范化目标：
    - 删除空子表达式
    - 对 and/or 做常量折叠（true/false）
    - 对单元素 and/or 做降维（and([x]) -> x）
    - 保持结构稳定，便于策略编译与冲突检测

    Args:
        cond: 原始 DSL 条件

    Returns:
        Dict[str, Any]: 规范化后的条件
    """
    if not cond:
        return {'true': True}

    # 1) 常量直接返回
    if cond.get('true') is True:
        return {'true': True}
    if cond.get('false') is True:
        return {'false': True}

    # 2) NOT：递归规范化内部，再处理常量折叠
    if 'not' in cond:
        inner = normalize(cond['not'])
        if inner.get('true') is True:
            return {'false': True}
        if inner.get('false') is True:
            return {'true': True}
        return {'not': inner}

    # 3) AND：过滤恒真子句；若存在恒假则整体恒假
    if 'and' in cond:
        items = [normalize(x) for x in cond['and']]
        # 删除 true 子句：and(true, X) == and(X)
        items2 = [x for x in items if not (isinstance(x, dict) and x.get('true') is True)]
        # 若任一子句恒假，则整体恒假
        if any(isinstance(x, dict) and x.get('false') is True for x in items2):
            return {'false': True}
        if len(items2) == 0:
            return {'true': True}
        if len(items2) == 1:
            return items2[0]
        return {'and': items2}

    # 4) OR：过滤恒假子句；若存在恒真则整体恒真
    if 'or' in cond:
        items = [normalize(x) for x in cond['or']]
        items2 = [x for x in items if not (isinstance(x, dict) and x.get('false') is True)]
        if any(isinstance(x, dict) and x.get('true') is True for x in items2):
            return {'true': True}
        if len(items2) == 0:
            return {'false': True}
        if len(items2) == 1:
            return items2[0]
        return {'or': items2}

    # 5) 原子谓词：保持原样（可在此处做键合法性校验/类型检查）
    return cond
