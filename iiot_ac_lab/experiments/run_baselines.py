"""Baseline（B0-B3）实验脚本（最小框架）

说明：
- B3：使用 Host 默认策略（RBAC+ABAC）即可跑通。
- B0/B1/B2：需要你在论文中明确对照组含义后，调整 Proxy 开关或 Host 策略集。
  - B0：绕过 Proxy 直连 PLC
  - B1：仅 RBAC（Proxy 中 ABAC 判决关闭或策略集为空）
  - B2：仅 ABAC（Proxy 中 RBAC 基线全放行）
"""

from __future__ import annotations

import argparse
import requests


def main():
    """Baseline 脚本入口：用于触发 Proxy 刷新并提示后续压测步骤。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--host', default='http://127.0.0.1:18000')
    parser.add_argument('--proxy', default='http://127.0.0.1:18050')
    args = parser.parse_args()

    print('B3：刷新 Proxy 获取默认策略包与撤销列表')
    requests.post(f"{args.proxy}/v1/admin/refresh", timeout=5).raise_for_status()
    print('完成。请用 terminal/client.py 跑压测并保存 JSONL 日志。')


if __name__ == '__main__':
    main()

