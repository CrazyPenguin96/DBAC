"""host.policy_engine.bytecode
================================

本文件实现“条件表达式 -> 字节码”的编译与执行。

为何需要字节码：
- 在 Proxy/PEP 侧的在线判决路径中，条件求值应尽量低开销、可短路；
- Host 侧可提前把 DSL 规范化并编译为指令序列，Proxy 只需解释执行；
- 指令序列结构化（dict），便于日志与调试，也便于论文中描述“编译优化”。

指令集（每条指令为 dict）：
- {"op": "EVAL_EQ",  "k": "env.alarm_level", "v": 2}
- {"op": "EVAL_IN",  "k": "sub.org", "vs": ["A","B"]}
- {"op": "EVAL_RNG", "k": "env.temp", "l": 0, "u": 80}
- {"op": "PUSH", "v": true/false}
- {"op": "NOT"}
- {"op": "JMP_IF_FALSE", "to": pc}   # 若栈顶为 False 跳转
- {"op": "JMP_IF_TRUE",  "to": pc}   # 若栈顶为 True 跳转
- {"op": "JMP", "to": pc}            # 无条件跳转

执行约定：
- 执行结束后，栈顶布尔值为最终结果；
- 任何未知指令或异常按 False 处理（保守拒绝思想）。
"""

from __future__ import annotations

from typing import Any, Dict, List


def compile_cond_to_bytecode(cond: Dict[str, Any]) -> List[Dict[str, Any]]:
    """将 DSL cond 编译为字节码指令序列。

    编译策略：
    - 对 AND / OR 实现短路求值：
      * AND：任一子句为 False 则整体 False
      * OR：任一子句为 True 则整体 True
    - 使用 JMP_IF_FALSE / JMP_IF_TRUE 实现跳转

    Args:
        cond: 规范化后的 cond（建议先 normalize）

    Returns:
        List[dict]: 指令序列
    """
    code: List[Dict[str, Any]] = []

    def emit(inst: Dict[str, Any]) -> int:
        """追加指令并返回其 pc（用于回填跳转目标）。"""
        code.append(inst)
        return len(code) - 1

    def patch(pc: int, to: int) -> None:
        """回填跳转目标。"""
        code[pc]['to'] = to

    def gen(node: Dict[str, Any]) -> None:
        """递归生成字节码。"""
        if not node:
            emit({'op': 'PUSH', 'v': True})
            return

        # 常量 true/false
        if node.get('true') is True:
            emit({'op': 'PUSH', 'v': True})
            return
        if node.get('false') is True:
            emit({'op': 'PUSH', 'v': False})
            return

        # 原子谓词：直接生成 EVAL 指令（执行时从 flat_ctx 读取值）
        if 'eq' in node:
            emit({'op': 'EVAL_EQ', **node['eq']})
            return
        if 'in' in node:
            emit({'op': 'EVAL_IN', **node['in']})
            return
        if 'rng' in node:
            emit({'op': 'EVAL_RNG', **node['rng']})
            return

        # NOT：对子表达式求值后再 NOT
        if 'not' in node:
            gen(node['not'])
            emit({'op': 'NOT'})
            return

        # AND：对每个子项求值，若任一为 False 则跳转到统一 False 分支
        if 'and' in node:
            # 记录所有需要回填的“若 False 跳转”指令
            jmp_to_false_pcs: List[int] = []

            for child in node['and']:
                gen(child)
                # 若 child 为 False，则 short-circuit，跳到 false_label
                jmp_to_false_pcs.append(emit({'op': 'JMP_IF_FALSE', 'to': -1}))

            # 如果所有 child 都为 True，则 AND 结果为 True
            emit({'op': 'PUSH', 'v': True})
            end_pc = emit({'op': 'JMP', 'to': -1})

            # false_label：AND 失败统一落点
            false_label = len(code)
            emit({'op': 'PUSH', 'v': False})

            # 回填跳转
            for pc in jmp_to_false_pcs:
                patch(pc, false_label)
            patch(end_pc, len(code))
            return

        # OR：对每个子项求值，若任一为 True 则跳转到统一 True 分支
        if 'or' in node:
            jmp_to_true_pcs: List[int] = []

            for child in node['or']:
                gen(child)
                # 若 child 为 True，则 short-circuit，跳到 true_label
                jmp_to_true_pcs.append(emit({'op': 'JMP_IF_TRUE', 'to': -1}))

            # 如果所有 child 都为 False，则 OR 结果为 False
            emit({'op': 'PUSH', 'v': False})
            end_pc = emit({'op': 'JMP', 'to': -1})

            # true_label：OR 成功统一落点
            true_label = len(code)
            emit({'op': 'PUSH', 'v': True})

            # 回填跳转
            for pc in jmp_to_true_pcs:
                patch(pc, true_label)
            patch(end_pc, len(code))
            return

        # 未知结构：保守处理为 False（避免错误放行）
        emit({'op': 'PUSH', 'v': False})

    gen(cond)
    return code


def exec_bytecode(code: List[Dict[str, Any]], flat_ctx: Dict[str, Any]) -> bool:
    """执行字节码并返回布尔结果。

    Args:
        code: 指令序列
        flat_ctx: 扁平化上下文字典，例如 {'env.alarm_level':2, 'sub.role':'operator'}

    Returns:
        bool: 条件表达式求值结果
    """
    stack: List[bool] = []  # 简单布尔栈
    pc = 0  # program counter

    while pc < len(code):
        inst = code[pc]
        op = inst.get('op')

        # -------- 原子谓词求值 --------
        if op == 'EVAL_EQ':
            k = inst.get('k')
            v = inst.get('v')
            stack.append(flat_ctx.get(k) == v)
            pc += 1
            continue

        if op == 'EVAL_IN':
            k = inst.get('k')
            vs = inst.get('vs', [])
            stack.append(flat_ctx.get(k) in vs)
            pc += 1
            continue

        if op == 'EVAL_RNG':
            k = inst.get('k')
            l = inst.get('l')
            u = inst.get('u')
            x = flat_ctx.get(k)
            try:
                # 数值范围：若 x 非数值，按 False 处理
                stack.append((x is not None) and (l <= x <= u))
            except Exception:
                stack.append(False)
            pc += 1
            continue

        # -------- 栈操作/逻辑操作 --------
        if op == 'PUSH':
            stack.append(bool(inst.get('v')))
            pc += 1
            continue

        if op == 'NOT':
            v = stack.pop() if stack else False
            stack.append(not v)
            pc += 1
            continue

        # -------- 跳转指令（短路）--------
        if op == 'JMP_IF_FALSE':
            v = stack.pop() if stack else False
            pc = int(inst.get('to', pc + 1)) if not v else (pc + 1)
            continue

        if op == 'JMP_IF_TRUE':
            v = stack.pop() if stack else False
            pc = int(inst.get('to', pc + 1)) if v else (pc + 1)
            continue

        if op == 'JMP':
            pc = int(inst.get('to', pc + 1))
            continue

        # 未知指令：保守返回 False
        return False

    # 程序结束：栈顶为结果；若栈空则按 False
    return bool(stack[-1]) if stack else False
