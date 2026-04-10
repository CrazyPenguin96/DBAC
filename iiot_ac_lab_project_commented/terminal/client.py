"""terminal.client
===================

该模块模拟 IIoT/SCADA 场景中的 HMI/工程站（Terminal），用于：

1) 以可控负载向 Proxy/PEP 发起访问请求；
2) 在 Terminal 侧记录端到端时延 e2e（t7 - t0）；
3) 将每条请求的结果写入 JSONL，供离线脚本分析（experiments.analyze）。

它对应论文实验矩阵中的：
- Baseline（B0~B3）：对比不同访问控制策略/路径
- 并发扫频（E2）：通过 --concurrency 提升并发压力
- 网络弱化（E1）：由 ns-3 控制链路 RTT/丢包；Terminal 侧不需要额外改动

注意：
Terminal 仅负责负载生成与日志记录，不承担决策逻辑。
"""

from __future__ import annotations

import argparse
import json
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, Optional

import requests

from common.models import ScadaRequest
from common.utils import mono_ns


def send_one(
    proxy: str,
    subject_id: str,
    object_id: str,
    op: str,
    token: Optional[str],
    meta: Dict[str, Any],
) -> Dict[str, Any]:
    """发送单次请求到 Proxy，并返回 Proxy 响应 + e2e 时延。

    Args:
        proxy: Proxy/PEP 的 base URL，例如 http://10.0.0.2:18050
        subject_id: 主体ID（用户/终端），用于 RBAC/ABAC 决策
        object_id: 资源ID（设备/点位/参数），用于 object pattern 匹配
        op: 动作类型（read/write/admin），与策略 target.op 对齐
        token: 可选的工单/JIT 令牌（字符串），用于会话属性 sess.token
        meta: 元数据（可选），用于模拟工业协议字段（寄存器/功能码等）

    Returns:
        dict: Proxy 返回的 JSON（包含 decision、reason、proxy_dur_ns 等）并补充 e2e_ns
    """
    # 每条请求生成唯一 ID，便于跨节点关联与审计
    request_id = str(uuid.uuid4())

    # Terminal 侧 t0：发送前时间戳（单调时钟，避免系统时间回拨）
    t0 = mono_ns()

    # 构造统一请求模型（Pydantic 负责字段校验）
    req = ScadaRequest(
        request_id=request_id,
        subject_id=subject_id,
        object_id=object_id,
        op=op,
        token=token,
        meta=meta,
    )

    # 发送到 Proxy 统一入口
    url = proxy.rstrip('/') + '/v1/scada/req'
    r = requests.post(url, json=req.model_dump(), timeout=10)

    # Terminal 侧 t7：收到响应时间戳
    t7 = mono_ns()

    # 将 Proxy 返回解析为 dict，并补充 e2e
    data = r.json()
    data['e2e_ns'] = int(t7 - t0)

    return data


def main() -> None:
    """命令行入口：批量发请求并写 JSONL。"""
    parser = argparse.ArgumentParser(description='Terminal/HMI 负载生成器')
    parser.add_argument('--proxy', required=True, help='Proxy base URL，例如 http://10.0.0.2:18050')
    parser.add_argument('--subject', required=True, help='主体 ID，例如 op_1 / eng_1')
    parser.add_argument('--object', dest='object_id', required=True, help='资源 ID，例如 /plant1/line1/plc1/pointA')
    parser.add_argument('--op', default='read', choices=['read', 'write', 'admin'], help='动作类型')
    parser.add_argument('--token', default=None, help='可选工单/JIT token（用于临时授权）')
    parser.add_argument('--count', type=int, default=100, help='请求总数')
    parser.add_argument('--concurrency', type=int, default=1, help='并发数，用于压测吞吐/饱和点')
    parser.add_argument('--out', default='', help='输出 JSONL 文件（为空则不写文件）')

    # meta 用于模拟工业报文字段；保持 JSON 字符串输入可复现
    parser.add_argument('--meta', default='{}', help='JSON 格式的 meta，例如 {"reg":1,"fc":3}')

    args = parser.parse_args()

    # 解析 meta JSON
    meta: Dict[str, Any] = json.loads(args.meta)

    # 结果列表用于快速统计
    results: list[Dict[str, Any]] = []

    # 若需要写文件，打开 JSONL 输出
    out_f = open(args.out, 'w', encoding='utf-8') if args.out else None

    # 使用线程池产生并发（足以用于实验；更复杂场景可换成 asyncio）
    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futs = [
            ex.submit(send_one, args.proxy, args.subject, args.object_id, args.op, args.token, meta)
            for _ in range(args.count)
        ]

        # as_completed 使我们能够按完成顺序写日志（避免等待最慢请求）
        for fut in as_completed(futs):
            res = fut.result()
            results.append(res)

            # 关键：每行 JSON + '\n'，形成 JSONL 便于流式处理
            if out_f:
                out_f.write(json.dumps(res, ensure_ascii=False) + '\n')

    if out_f:
        out_f.close()

    # --- 快速统计（控制台输出）---
    allow = sum(1 for x in results if x.get('decision') == 'Permit')
    deny = len(results) - allow

    # 端到端时延样本（纳秒 -> 毫秒）
    e2e = sorted([int(x.get('e2e_ns', 0)) for x in results])

    def q(p: float) -> float:
        """近似分位数（毫秒），用于快速查看。"""
        if not e2e:
            return 0.0
        idx = int(p * (len(e2e) - 1))
        return e2e[idx] / 1e6

    print(f'总请求={len(results)} 允许={allow} 拒绝={deny}')
    print(f'P50={q(0.50):.3f}ms P95={q(0.95):.3f}ms P99={q(0.99):.3f}ms')


if __name__ == '__main__':
    main()
