"""故障注入实验框架（占位实现）

- F1：撤销链路：Host POST /v1/revocations 后，观察 Proxy 首次拒绝出现时间
- F2：策略更新：Host 更新策略并 compile，观察 Proxy refresh 后生效时间
- F3：控制面断链：临时阻断 Proxy->Host 通信（iptables / ns-3 分区），观察降级策略

该脚本给出流程提示，你可结合 ns-3/iptables 实现自动化注入。
"""

from __future__ import annotations

import argparse


def main():
    """故障注入脚本入口（占位）：结合 ns-3/iptables 实现撤销/更新/断链注入。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--help-only', action='store_true')
    _ = parser.parse_args()
    print('故障注入需要结合你的 ns-3 或系统命令实现，本仓库提供 API 与指标定义。')


if __name__ == '__main__':
    main()

