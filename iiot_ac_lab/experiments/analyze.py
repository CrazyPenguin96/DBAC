"""experiments.analyze
======================

该模块用于对 Terminal 侧输出的 JSONL 日志进行离线分析，生成论文所需的
**最小指标集合**（可按需扩展）：

- 正确性：Permit/Deny 计数；若日志包含 expected_decision，可计算 FAR/FDR
- 性能：端到端时延（P50/P95/P99），代理处理时延、PLC处理时延、网络残差时延
- 稳定性：抖动 jitter（相邻 e2e 时延差的平均绝对值）

输入日志字段约定（Terminal 写入每行一条 JSON）：
- e2e_ns: 端到端时延（纳秒）
- proxy_dur_ns: 代理侧处理持续时间（纳秒）
- plc_dur_ns: PLC 侧处理持续时间（纳秒）
- net_residual_ns: 网络残差（纳秒），通常由 e2e - proxy - plc 得到
- decision: 'Permit' / 'Deny'
- expected_decision: （可选）真值标签，用于 FAR/FDR

输出：
- metrics.json：结构化指标
- metrics.csv：一行 CSV，便于导入表格软件或绘图脚本

注意：
本模块不依赖系统时钟同步；所有时延均来自单节点内部的 duration 字段或 e2e。
"""

from __future__ import annotations

import argparse
import json
from typing import Any, Dict, List


def _ns_to_ms(ns: int) -> float:
    """纳秒转毫秒。

    Args:
        ns: 时间（纳秒）

    Returns:
        float: 时间（毫秒）
    """
    return float(ns) / 1e6


def quantile(xs: List[float], p: float) -> float:
    """计算分位数（采用简单的 nearest-rank 近似）。

    学术论文实验通常只需要稳定可复现的分位数计算。这里不引入外部依赖，
    对样本排序后按索引取值。

    Args:
        xs: 样本列表（单位：毫秒）
        p: 分位点，例如 0.95 / 0.99

    Returns:
        float: 对应分位数值；若 xs 为空返回 0.0
    """
    if not xs:
        return 0.0
    xs = sorted(xs)
    idx = int(p * (len(xs) - 1))
    return xs[idx]


def compute_far_fdr(rows: List[Dict[str, Any]]) -> Dict[str, float]:
    """若存在 expected_decision 字段，计算 FAR/FDR。

    FAR（False Allow Rate）：期望拒绝但系统允许的比例
    FDR（False Deny Rate）：期望允许但系统拒绝的比例

    Args:
        rows: 终端日志行（已解析为 dict）

    Returns:
        dict: {'far':..., 'fdr':...}；若缺少标签则返回空字典
    """
    # 若没有任何行包含 expected_decision，则直接返回空
    if not any('expected_decision' in r for r in rows):
        return {}

    total = len(rows)
    false_allow = 0
    false_deny = 0

    for r in rows:
        exp = r.get('expected_decision')
        got = r.get('decision')
        # 对缺失标签的行采取“跳过”策略，避免污染统计
        if exp is None or got is None:
            continue
        if exp == 'Deny' and got == 'Permit':
            false_allow += 1
        if exp == 'Permit' and got == 'Deny':
            false_deny += 1

    return {
        'far': false_allow / total if total else 0.0,
        'fdr': false_deny / total if total else 0.0,
    }


def main() -> None:
    """命令行入口：读取 JSONL，生成 metrics.json / metrics.csv。"""
    parser = argparse.ArgumentParser(description='IIoT/SCADA 访问控制实验日志分析器')
    parser.add_argument('--terminal-log', required=True, help='Terminal 输出的 JSONL 文件路径')
    parser.add_argument('--out-json', default='metrics.json', help='输出 JSON 指标文件路径')
    parser.add_argument('--out-csv', default='metrics.csv', help='输出 CSV 指标文件路径')
    args = parser.parse_args()

    # 1) 读取 Terminal JSONL 日志
    rows: List[Dict[str, Any]] = []
    with open(args.terminal_log, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))

    # 2) 提取时延序列（单位统一为毫秒）
    e2e_ms = [_ns_to_ms(int(r.get('e2e_ns', 0))) for r in rows]
    proxy_ms = [_ns_to_ms(int(r.get('proxy_dur_ns', 0))) for r in rows]
    plc_ms = [_ns_to_ms(int(r.get('plc_dur_ns', 0))) for r in rows]
    net_ms = [_ns_to_ms(int(r.get('net_residual_ns', 0))) for r in rows]

    # 3) 抖动：相邻 e2e 差的平均绝对值
    jitter_ms = 0.0
    if len(e2e_ms) >= 2:
        diffs = [abs(e2e_ms[i] - e2e_ms[i - 1]) for i in range(1, len(e2e_ms))]
        jitter_ms = sum(diffs) / len(diffs)

    # 4) 允许/拒绝计数
    allow_cnt = sum(1 for r in rows if r.get('decision') == 'Permit')
    deny_cnt = len(rows) - allow_cnt

    metrics: Dict[str, Any] = {
        'total': len(rows),
        'permit': allow_cnt,
        'deny': deny_cnt,
        # e2e（论文主要关注）
        'e2e_ms_p50': quantile(e2e_ms, 0.50),
        'e2e_ms_p95': quantile(e2e_ms, 0.95),
        'e2e_ms_p99': quantile(e2e_ms, 0.99),
        # 分解项（便于归因）
        'proxy_ms_p95': quantile(proxy_ms, 0.95),
        'plc_ms_p95': quantile(plc_ms, 0.95),
        'net_ms_p95': quantile(net_ms, 0.95),
        # 稳定性
        'jitter_ms': jitter_ms,
    }

    # 5) 若存在真值标签，补充 FAR/FDR
    metrics.update(compute_far_fdr(rows))

    # 6) 输出文件
    with open(args.out_json, 'w', encoding='utf-8') as f:
        json.dump(metrics, f, ensure_ascii=False, indent=2)

    with open(args.out_csv, 'w', encoding='utf-8') as f:
        keys = list(metrics.keys())
        # CSV 第一行：表头
        f.write(','.join(keys) + '\n')
        # CSV 第二行：对应值
        f.write(','.join(str(metrics[k]) for k in keys) + '\n')

    # 7) 控制台输出（便于快速查看）
    print(json.dumps(metrics, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
