"""proxy.cache
================

Proxy/PEP 本地缓存（简化版）

为了满足论文实验中的时延约束（P95/P99），PEP 侧通常需要一定缓存策略：
- 上下文快照（Context Snapshot）缓存：减少对 Host/AA 的控制面请求
- 判决结果缓存（Decision Cache）：在重复访问模式下减少重复求值开销

本文件提供一个轻量的 LRU + TTL 缓存实现：
- 使用 OrderedDict 保持访问顺序；
- 每个条目记录过期时间 exp；
- get 时若过期则删除并返回 None；
- put 时可指定 ttl_sec，未指定则使用 default_ttl_sec。

注意：
- 本实现线程安全性较弱（原型适用）。并发较高时建议加锁或使用线程安全缓存。
- 论文实验中，Proxy 通常单进程运行，因此风险可接受。
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Optional, Tuple
import time


class LRUCache:
    """带 TTL 的 LRU 缓存。

    Attributes:
        capacity: 最大条目数，超过后淘汰最久未使用条目
        default_ttl_sec: 默认 TTL（秒）
    """

    def __init__(self, capacity: int = 10_000, default_ttl_sec: float = 2.0):
        """构造函数：初始化容量、TTL 与内部 OrderedDict。"""
        self.capacity = int(capacity)
        self.default_ttl_sec = float(default_ttl_sec)
        self._d: OrderedDict[str, Tuple[float, Any]] = OrderedDict()

    def get(self, k: str) -> Optional[Any]:
        """获取缓存值。

        Steps:
        1) 若 key 不存在，返回 None
        2) 若存在但过期，删除并返回 None
        3) 若有效，移动到队尾（最近使用），并返回 value
        """
        if k not in self._d:
            return None

        exp, v = self._d.pop(k)  # pop 后再插回用于更新 LRU 顺序
        now = time.time()

        # 过期则丢弃
        if exp <= now:
            return None

        # 未过期：插回队尾（最近使用）
        self._d[k] = (exp, v)
        return v

    def put(self, k: str, v: Any, ttl_sec: Optional[float] = None) -> None:
        """写入缓存。

        Args:
            k: key
            v: value
            ttl_sec: 可选 TTL（秒）；不提供则使用 default_ttl_sec
        """
        # 计算过期时间
        now = time.time()
        exp = now + (float(ttl_sec) if ttl_sec is not None else self.default_ttl_sec)

        # 若已存在则先删除再插入（更新顺序）
        if k in self._d:
            self._d.pop(k)

        self._d[k] = (exp, v)

        # 超容量则淘汰最久未使用
        while len(self._d) > self.capacity:
            self._d.popitem(last=False)  # last=False => FIFO（最久未使用在最前）

    def clear(self) -> None:
        """清空缓存（用于管理接口与实验复位）。"""
        self._d.clear()

    def __len__(self) -> int:
        """返回当前缓存条目数。"""
        return len(self._d)
