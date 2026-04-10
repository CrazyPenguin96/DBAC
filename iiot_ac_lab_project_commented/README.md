# IIoT/SCADA 访问控制验证原型（RBAC+ABAC 混合 + 边缘执行与治理闭环）

本仓库用于复现并验证你论文/开题中提出的 **RBAC+ABAC 混合工业上下文访问控制模型**，并支撑实验评估部分的关键指标验证：
- 正确性：Permit/Deny 一致性、（可选）FAR/FDR
- 性能：端到端时延（P95/P99）、代理处理时延、PLC处理时延、网络残差、抖动
- 治理：撤销生效时延、策略更新生效时延、冲突检测输出
- 可用性：控制面断链降级（DENY_ON_ATTR_MISS）、故障注入流程

## 1. 部署拓扑（与你的环境一一对应）

- **Host（Ubuntu VM）**：运行 `host/app.py`
  - RBAC 用户角色管理
  - ABAC 策略管理、编译（PolicyCompile）、冲突检测（ConflictCheck）
  - 策略编译包分发（policy bundle）
  - 属性快照服务（AA：context snapshot + TTL）
  - 撤销列表（版本化）
  - 工单/JIT token 签发（HMAC，实验用）

- **Proxy/PEP（Docker）**：运行 `proxy/app.py`
  - 拦截 Terminal -> PLC 的请求
  - 撤销优先（Fast Deny）
  - RBAC 基线过滤 + ABAC 细粒度求值（deny-overrides）
  - 缓存：属性快照 TTL 缓存 + 判决 LRU 缓存
  - 允许则转发 PLC 并返回业务结果

- **Terminal/HMI（树莓派）**：运行 `terminal/client.py`
  - 负载生成（支持并发）
  - 记录 e2e 时延并写入 JSONL

- **PLC（树莓派）**：运行 `plc/server.py`
  - 执行业务读写（模拟寄存器）
  - 返回 plc_dur_ns（PLC 内部处理持续时间）

## 2. 端口与默认地址

- Host: `http://<host-ip>:18000`
- Proxy: `http://<proxy-ip>:18050`
- PLC : `http://<plc-ip>:18080`

Proxy 通过环境变量/CLI 指向 Host 与 PLC：
- `HOST_BASE`（默认 `http://127.0.0.1:18000`）
- `PLC_BASE`（默认 `http://127.0.0.1:18080`）

## 3. 快速启动（本机/同机演示）

> 说明：真实实验中你会把 Host/Proxy/Terminal/PLC 分别部署到 VM、Docker、两台树莓派。
> 这里的 quickstart 仅用于本地自测。

### 3.1 安装依赖
```bash
pip install -r requirements.txt
```

### 3.2 启动 Host
```bash
python -m host.app --host 0.0.0.0 --port 18000 --data-dir ./data --hmac-secret dev-secret
```

### 3.3 启动 PLC
```bash
python -m plc.server --host 0.0.0.0 --port 18080
```

### 3.4 启动 Proxy
```bash
export HOST_BASE=http://127.0.0.1:18000
export PLC_BASE=http://127.0.0.1:18080
export HMAC_SECRET=dev-secret

python -m proxy.app --host 0.0.0.0 --port 18050
```

### 3.5 Terminal 发起请求并写日志
```bash
python -m terminal.client \
  --proxy http://127.0.0.1:18050 \
  --subject op_1 \
  --object /plant1/line1/plc1/pointA \
  --op read \
  --count 1000 \
  --concurrency 10 \
  --out terminal.jsonl
```

### 3.6 计算指标
```bash
python -m experiments.analyze --terminal-log terminal.jsonl --out-json metrics.json --out-csv metrics.csv
```

## 4. 工单/JIT token 示例

### 4.1 Host 签发 token
```bash
curl -X POST http://127.0.0.1:18000/v1/jit/token \
  -H 'Content-Type: application/json' \
  -d '{"subject_id":"vendor_1","object_id":"/plant1/line1/plc1/pointA","ttl_ms":60000}'
```

### 4.2 Terminal 携带 token 发起 write
```bash
python -m terminal.client \
  --proxy http://127.0.0.1:18050 \
  --subject vendor_1 \
  --object /plant1/line1/plc1/pointA \
  --op write \
  --token <TOKEN_FROM_HOST> \
  --meta '{"value":123}' \
  --count 100 \
  --concurrency 5 \
  --out jit_write.jsonl
```

## 5. 目录结构

- `host/`：控制面（PAP/PDP/AA）
- `proxy/`：边缘执行点（PEP）
- `terminal/`：负载生成与日志
- `plc/`：PLC 模拟
- `common/`：模型与工具
- `experiments/`：实验编排与指标计算
- `tests/`：pytest 单元测试
- `docs/`：API、部署、实验说明

## 6. 学术复现实验写法建议（与你的指标体系对齐）

- 所有请求必须携带 `request_id`，并在 Terminal/Proxy/PLC 三端记录持续时间字段，满足可归因分解。
- 端到端时延（e2e）由 Terminal 计算；Proxy 与 PLC 各自返回内部 dur_ns，避免跨节点 NTP 依赖。
- 每个实验点建议 N>=1000 请求，重复 K>=5 轮，报告 95% 置信区间（可在 `experiments/analyze.py` 扩展 bootstrap）。

如需与你的 ns-3 拓扑脚本对接，请阅读：`docs/deployment.md`。
