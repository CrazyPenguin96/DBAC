"""变量扰动实验框架（占位实现）

- E1：网络弱化（由 ns-3 外部控制）
- E2：并发扫频（Terminal --concurrency）
- E3：策略规模（Host 写入不同策略集并 compile）
- E4：属性动态性（Host 注入不同 ttl / 属性源延迟模拟）

你可以按论文实验矩阵把每个配置点封装为函数并输出 run_id 目录。
"""

from __future__ import annotations

import argparse


def main():
    """实验扫频脚本入口（占位）：用于根据论文实验矩阵编排不同变量扰动。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--help-only', action='store_true')
    _ = parser.parse_args()
    print('请根据论文实验矩阵（E1-E4）在该脚本中补齐自动化编排；核心 API 已提供。')


if __name__ == '__main__':
    main()

