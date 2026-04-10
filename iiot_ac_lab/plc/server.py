"""plc.server
===============

PLC 模拟节点（树莓派 PLC 侧）
----------------------------

该模块用于模拟工业控制器（PLC）的最小业务逻辑，满足实验需要：

- 接收 Proxy 转发的 ScadaRequest
- 根据 op/object_id/meta 生成确定性的业务响应
- 计算并返回 plc_dur_ns（PLC 内部处理持续时间）

说明：
- 真实 PLC 通常不应承担复杂访问控制；访问控制更适合在 Proxy/网关侧实施
- 因此 PLC 端只负责“业务执行”，用于评估访问控制引入的额外开销
"""

from __future__ import annotations

import argparse
from typing import Any, Dict

from fastapi import FastAPI

from common.models import ScadaRequest
from common.utils import mono_ns

app = FastAPI(title='IIoT PLC Simulator', version='0.2')

# 简化的点位寄存器存储（内存态）
REGS: Dict[str, Any] = {
    '/plant1/line1/plc1/pointA': 42,
    '/plant1/line1/plc1/pointB': 7,
}


@app.get('/v1/health')
def health() -> Dict[str, Any]:
    """健康检查。"""
    return {'ok': True, 'points': len(REGS)}


@app.post('/v1/plc/execute')
def execute(req: ScadaRequest) -> Dict[str, Any]:
    """执行一次 PLC 操作（读/写/管理）。

    Args:
        req: ScadaRequest（来自 Proxy）

    Returns:
        dict: 包含 plc_dur_ns 与业务字段
    """
    t0 = mono_ns()

    # object_id 作为寄存器 key
    key = req.object_id

    # 读操作：返回当前值
    if req.op == 'read':
        value = REGS.get(key, None)
        res = {'ok': True, 'op': 'read', 'object_id': key, 'value': value}

    # 写操作：从 meta 中读取 value 并写入
    elif req.op == 'write':
        new_value = req.meta.get('value', None)
        REGS[key] = new_value
        res = {'ok': True, 'op': 'write', 'object_id': key, 'value': new_value}

    # admin：示例为重置寄存器
    elif req.op == 'admin':
        REGS[key] = 0
        res = {'ok': True, 'op': 'admin', 'object_id': key, 'value': 0}

    else:
        res = {'ok': False, 'error': f'unsupported op={req.op}'}

    t1 = mono_ns()
    res['plc_dur_ns'] = int(t1 - t0)
    return res


def main() -> None:
    """CLI 入口：启动 PLC 模拟服务。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=18080)
    args = parser.parse_args()

    import uvicorn
    uvicorn.run('plc.server:app', host=args.host, port=args.port, reload=False)


if __name__ == '__main__':
    main()
