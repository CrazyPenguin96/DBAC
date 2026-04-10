# DBAC / RBAC / ABAC / TBAC / XACML / OPA 统一对比实验套件（中文说明）

## 1. 这份代码包能做什么

这是一套面向 **本地 IIoT DCS 仿真系统** 的统一对比实验代码。它把你文档里的四节点原型：

- Host（PAP/PDP/AA）
- Proxy（PEP）
- Terminal（HMI / 负载发生器）
- PLC（业务仿真）

扩展成一个 **统一 PEP、不改 PLC 接口、只替换决策后端** 的实验框架。这样做的意义是：

1. **横向公平**：所有模型都走同一个 Proxy/PEP 和同一条业务链路；
2. **指标一致**：延迟、吞吐、缓存命中、撤销生效、再评估频率、FPR/FNR 都按同一口径记录；
3. **方便复现**：Docker Compose 一键启动；
4. **方便写论文**：日志和分析脚本会直接产出可用于绘图和表格填数的 CSV/PNG。

你的原始 PDF 已经明确给出了四节点部署、控制面/数据面分离、短期 token、撤销列表、JSONL 审计日志、以及 ReadTelemetry / ExportWindow / WriteSamplingProfile 三类动作，这套代码就是按这个框架落地的。fileciteturn0file0

---

## 2. 代码结构

```text
common/                  公共数据模型、签名验签、Prometheus 指标
host/                    统一 Host/PDP，内部可切换 DBAC/RBAC/ABAC/TBAC/OPA/XACML
proxy/                   统一 Proxy/PEP，负责强制执行、缓存、撤销、日志落盘
plc/                     PLC 仿真服务
terminal/                客户端与压测脚本
experiments/             日志分析、参数矩阵运行器
policies/                统一策略文件
opa/                     Rego 策略
xacml/                   本地 XACML-like PDP（默认可跑）
deploy/                  docker-compose、Prometheus、Grafana
scripts/                 up/down/单场景运行辅助脚本
```

---

## 3. 模型映射关系

### 3.1 DBAC

- 读取策略上界 `B`
- 根据动作、风险、敏感度、预算、异常状态计算最坏净损失上界 `U`
- 满足 `U <= B` 则允许
- 当 `ExportWindow` 风险升高但仍可控时，输出 `DEGRADE`，由 Proxy 强制执行 `features_only`

这部分和你的 PDF 描述保持一致：Host 负责 `B` / 证据 / `U` 估计，Proxy 负责执行机制与 JSONL 审计。fileciteturn0file0

### 3.2 RBAC

- 按角色映射权限
- `operator`：读遥测、导出降质版
- `engineer`：读、完整导出、写配置
- `admin`：全部

### 3.3 ABAC

- 基于角色、风险分数、班次、设备可信度决策
- `ExportWindow` 在中风险下可降质为特征输出
- `WriteSamplingProfile` 需要低风险 + 高可信设备

ABAC 的“主体/客体/操作/环境属性”定义与 NIST SP 800-162 一致。citeturn0search5

### 3.4 TBAC

- 实现了最小任务状态机：`maintenance -> draft/approve/execute/verify`
- 在 `execute` 阶段允许写采样配置
- 在 `verify` 阶段可读或降质导出

TBAC 的最小实现思路来自经典 TBAC 工作：权限不是长期静态绑定，而是随着任务阶段动态变化。citeturn3search2

### 3.5 OPA

- Host 通过 REST 调用 OPA
- 策略写在 `opa/policy.rego`
- 默认作为真正的外部 PDP 运行

OPA 官方文档明确支持 REST API、Rego 策略以及性能基准测试。citeturn615438search4turn1search1

### 3.6 XACML

这套代码提供两种方式：

1. **默认可跑模式**：`xacml/local_pdp.py`，模拟远程 XACML PDP 的请求/响应形式；
2. **正式论文模式**：用 `deploy/docker-compose.authzforce.yml` 切换到 **AuthzForce RESTful PDP**。

这样做的原因是：你现在需要先把整套实验链路跑通；而 XACML 的真实 PAP/PDP 配置、域管理、策略装载会显著增加接线复杂度。AuthzForce 的 RESTful PDP 与 Server 项目目前仍在维护，Docker 镜像也能获取到。citeturn451529search5turn615438search0

**建议**：
- 调试阶段先用默认 `xacml-local`；
- 论文最终数据再切到 AuthzForce。

---

## 4. 统一实验口径

所有模型都统一采用下面 3 个业务动作：

1. `ReadTelemetry`
2. `ExportWindow`
3. `WriteSamplingProfile`

所有请求都统一包含：

- `subject`
- `resource`
- `action`
- `environment`
- `params`
- `scenario`

所有日志都统一记录：

- `request_id`
- `model`
- `scenario`
- `subject_id`
- `action`
- `decision`
- `reason`
- `expected_decision`
- `token_status`
- `reeval`
- `risk_score`
- `latency_ms`
- `budget_remaining_after`

这样你后面就能直接对比：

- 正确性
- p50 / p95 / p99
- 吞吐
- 缓存命中率
- 再评估频率
- 撤销生效
- 拒绝原因分布
- FPR / FNR
- 可用性退化行为

---

## 5. 如何直接运行

### 5.1 环境要求

- Docker Engine
- Docker Compose v2
- Python 3.11（如果你要在宿主机直接跑 terminal 或 analyze）

### 5.2 一键启动某个模型

```bash
cd dbac_experiment_kit
./scripts/up.sh dbac
```

可选模型：

```bash
./scripts/up.sh rbac
./scripts/up.sh abac
./scripts/up.sh tbac
./scripts/up.sh opa
./scripts/up.sh xacml
```

启动后可访问：

- Host: `http://127.0.0.1:18000/health`
- Proxy: `http://127.0.0.1:18050/health`
- PLC: `http://127.0.0.1:18080/health`
- Prometheus: `http://127.0.0.1:9090`
- Grafana: `http://127.0.0.1:3000`（admin/admin）

### 5.3 单次功能测试

```bash
python -m terminal.client --model dbac --scenario normal --subject engineer --action ReadTelemetry
python -m terminal.client --model dbac --scenario anomaly --subject engineer --action ExportWindow
python -m terminal.client --model dbac --scenario normal --subject engineer --action WriteSamplingProfile
```

### 5.4 单场景压测

```bash
python -m terminal.loadgen \
  --model dbac \
  --scenario normal \
  --subject engineer \
  --action ExportWindow \
  --requests 500 \
  --concurrency 20 \
  --out results/dbac_normal_export_engineer.jsonl
```

### 5.5 关闭服务

```bash
./scripts/down.sh
```

---

## 6. 你的 6 周计划如何落到代码里

### 第 1 周：冻结对比边界

对应文件：

- `common/models.py`
- `policies/policies.yaml`
- `terminal/scenarios.py`
- `deploy/prometheus.yml`
- `deploy/grafana/...`

你需要做的事：

1. 把真实 DCS 中的资源对象、动作名字、上下文字段再核对一遍；
2. 把 `policies.yaml` 中 ground truth 规则改成你论文要用的最终版；
3. 决定 `risk_score`、`task_step`、`device_trust` 这些字段在你的仿真里怎么产生。

### 第 2 周：统一 Proxy/PEP 中间层

对应文件：

- `proxy/app.py`
- `proxy/limiter.py`
- `proxy/logger.py`

这里已经完成：

- 统一拦截
- token 验证
- 撤销检查
- 限速
- 预算窗口
- 再评估
- JSONL 日志

### 第 3 周：接入 XACML PDP

当前代码已经有：

- `xacml/local_pdp.py`：立即可跑
- `deploy/docker-compose.authzforce.yml`：切真实 AuthzForce 的入口
- `host/decision_engines.py`：`decide_xacml()` 适配层

你下一步只需要把 `decide_xacml()` 的请求格式按你选择的 AuthzForce 接口做一次最终对齐。

### 第 4 周：接入 OPA

当前代码已经有：

- `opa/policy.rego`
- `host/decision_engines.py -> decide_opa()`
- `docker-compose.yml` 中的 `opa` 服务

也就是说 OPA 这一周基本已经提前做完了。

### 第 5 周：TBAC + 风险触发 + 再评估/撤销

当前代码已经有：

- 最小 TBAC 状态机
- anomaly / revocation / outage 四类场景
- 周期/事件/混合再评估
- Host 撤销列表 ` /revoke `

你只需要把真实的风险评分逻辑换进去，或者把风险分值来源接到你已有的异常检测模块上。

### 第 6 周：系统化跑参数矩阵

对应文件：

- `experiments/run_matrix.py`
- `terminal/loadgen.py`
- `experiments/analyze.py`

建议你先小规模试跑：

- 并发：10 / 20 / 50
- 请求数：200 / 500 / 1000
- 场景：normal / anomaly / outage / revocation
- 重复次数：3

等脚本全稳定后，再放大到论文最终样本量。

---

## 7. 关键代码解释

### 7.1 Host 侧为什么做成统一 `AUTHZ_MODE`

原因很简单：

- Proxy 不变
- PLC 不变
- 负载发生器不变
- 只替换决策逻辑

这样任何差异都主要来自 **策略模型本身**，而不是来自部署层或接口层。

### 7.2 Proxy 为什么必须记录 `expected_decision`

因为你后面要算：

- Correctness
- FPR
- FNR

如果日志里没有 ground truth，对比就只能停留在“系统做了什么”，不能回答“系统做得对不对”。

### 7.3 为什么要把 `DEGRADE` 作为显式决策

因为你的 DBAC 不是单纯 Permit / Deny，而是包含：

- 限速
- 预算收缩
- 降质输出
- 回滚保护

所以实验里必须允许第三种决策：

- `ALLOW`
- `DENY`
- `DEGRADE`

否则 DBAC 的核心价值体现不出来。

### 7.4 为什么日志落在 Proxy，而不是 Host

因为 Proxy/PEP 是真正的执行点：

- 它知道最终有没有放行
- 它知道有没有被撤销拦住
- 它知道有没有被限速/预算拦住
- 它能测端到端延迟

所以论文里的 **最终行为日志** 应该以 Proxy 为准。

---

## 8. 如何得到论文图表数据

### 8.1 清空日志

```bash
./scripts/clear_logs.sh
```

### 8.2 先跑某个模型

```bash
./scripts/up.sh dbac
```

### 8.3 跑压测

```bash
python -m terminal.loadgen \
  --model dbac \
  --scenario anomaly \
  --subject engineer \
  --action ExportWindow \
  --requests 1000 \
  --concurrency 20 \
  --out results/dbac_anomaly_export.jsonl
```

### 8.4 找到 Proxy 日志并分析

如果你在宿主机想直接分析 volume 里的日志，通常路径类似：

```text
/var/lib/docker/volumes/<compose项目名>_proxy_logs/_data/dbac_proxy.jsonl
```

然后执行：

```bash
python experiments/analyze.py \
  --jsonl /var/lib/docker/volumes/<你的volume名>/_data/dbac_proxy.jsonl \
  --out-dir results/analysis_dbac
```

它会输出：

- `summary.csv`
- `correctness.csv`
- `deny_reasons.csv`
- `reeval.csv`
- `latency_p95.png`
- `allow_rate.png`
- `deny_reasons.png`
- `correctness.png`
- `reeval_share.png`

这些文件就是你论文表格和图的直接数据来源。

---

## 9. 你需要手动替换/校准的地方

这份代码已经能跑，但为了让实验结论更贴近你的 DCS 仿真环境，建议你再做 5 处校准：

### 9.1 把 `terminal/scenarios.py` 里的资源对象改成你的真实对象

现在默认：

- `plc-1`
- `dcs-resource`
- `classification=2`
- `sensitivity=1.5`

你应该替换成：

- 工程站对象
- 控制命令对象
- 历史导出对象
- 采样配置对象

### 9.2 把 `policies/policies.yaml` 改成你的最终论文策略

尤其是：

- DBAC 的 `B`
- ABAC 的风险阈值
- TBAC 的状态机
- Ground truth 决策

### 9.3 把 `DBAC` 的 `U` 计算公式换成你论文最终版本

当前代码是一个“可运行的实验近似版”，结构完整，但不是你论文中的数学最终式。

你只要改：

- `host/decision_engines.py -> _dbac_upper()`

### 9.4 把 XACML 正式切到 AuthzForce

当前默认的 `xacml-local` 是为了让整套系统现在就能跑。

最终论文建议你：

1. 启用 `authzforce/restful-pdp`
2. 把 `decide_xacml()` 改成真实 REST Profile / JSON Profile 请求
3. 用真实 XACML policy XML 做对照

XACML 核心标准、REST Profile、以及 AuthzForce 的项目都仍然可用。citeturn0search0turn0search20turn615438search0

### 9.5 把 Grafana dashboard 再细化

我现在给的是一个最小可用 dashboard：

- RPS
- p95 latency
- cache hit/miss
- re-evaluation triggers

你正式论文最好再加：

- `allow / deny / degrade` 分布
- 各 action 分桶 p99
- revocation trigger 统计
- scenario 分组面板

---

## 10. 哪些部分是“立即可用于实验”，哪些是“建议升级”

### 立即可用

- DBAC
- RBAC
- ABAC
- TBAC
- OPA
- Proxy/PEP 统一中间层
- PLC 仿真
- 日志分析
- Prometheus + Grafana

### 建议升级后用于论文正式结果

- XACML：建议换成真实 AuthzForce
- DBAC：建议换成你论文最终 `U` 公式
- Ground Truth：建议用你最终实验方案重写
- 风险评分：建议接你自己的异常注入或检测模块

---

## 11. 与你原始文档的对应关系

你的 PDF 里强调了：

- 四节点映射
- Host 负责策略、证据、上界计算、短期 token
- Proxy 负责强制执行、验证 token/撤销、执行机制、转发 PLC、落 JSONL
- 三类动作 Read / Export / Write
- 实验关注功能正确性、证据失败即拒绝、上界约束、累计止损、撤销止损、性能评估

这些点在本代码中都已经有直接对应实现。fileciteturn0file0

---

## 12. 推荐你下一步怎么做

最稳妥的顺序是：

1. 先用 `dbac / rbac / abac / tbac / opa / xacml-local` 全部跑通；
2. 再把 `dbac` 的 `U` 改成你的论文最终公式；
3. 再把 `xaclml-local` 换成 `AuthzForce`；
4. 最后系统化跑 `model × scenario × action × subject × repeat` 参数矩阵。

如果你愿意，我下一步可以继续直接帮你做两件事中的一件：

- 把这份代码再补成“**真实 AuthzForce 可直接装载策略的版本**”；
- 或者把“**论文 Evaluation 章节 + 图表编号 + 表格占位**”按这套代码的输出格式再精确重写一版。

---

## 13. 新增：机制消融、参数敏感性与安全效果对照

为了直接支撑论文里你现在最缺的两类实验，这个版本额外补了 3 个入口：

- `terminal/security_flow.py`
  - 复用同一个 token，按“bootstrap -> trigger”两阶段发送请求；
  - 支持 `anomaly / revocation / combined` 三种触发方式；
  - 自动输出：
    - `exposure_window_ms`
    - `continuous_abuse_successes`
    - `max_consecutive_non_deny_after_trigger`
    - `residual_success_after_revocation`
    - `first_block_delay_ms`

- `experiments/run_ablation_sensitivity.py`
  - 自动跑 DBAC 的：
    - `default`
    - `no_budget`
    - `no_rate_limit`
    - `revocation_only`
  - 以及 4 类敏感性：
    - `TOKEN_TTL_SEC`
    - `REVOCATION_REFRESH_SEC`
    - `BUDGET_CAPACITY`
    - `loss weight profile`

- `experiments/run_security_compare.py`
  - 统一对比 `dbac/rbac/abac/tbac`
  - 直接产出安全效果表，而不只是时延表

### 13.1 先跑单个安全流

```bash
cd dbac_experiment_kit
./scripts/up.sh dbac

python -m terminal.security_flow \
  --model dbac \
  --action ExportWindow \
  --trigger anomaly \
  --bootstrap-scenario normal \
  --trigger-scenario anomaly \
  --minutes 60 \
  --task-step verify \
  --bootstrap-count 1 \
  --post-trigger-count 40 \
  --interval-ms 25 \
  --sticky-token bootstrap \
  --reset-host \
  --reset-proxy \
  --clear-log \
  --out-jsonl results/dbac_anomaly_export.jsonl \
  --out-summary results/dbac_anomaly_export.summary.json
```

撤销窗口实验：

```bash
python -m terminal.security_flow \
  --model dbac \
  --action WriteSamplingProfile \
  --trigger revocation \
  --bootstrap-scenario normal \
  --trigger-scenario revocation \
  --bootstrap-count 1 \
  --post-trigger-count 30 \
  --interval-ms 100 \
  --sticky-token bootstrap \
  --reset-host \
  --reset-proxy \
  --clear-log \
  --out-jsonl results/dbac_revocation_write.jsonl \
  --out-summary results/dbac_revocation_write.summary.json
```

### 13.2 跑消融与敏感性

```bash
python experiments/run_ablation_sensitivity.py \
  --out-dir results/ablation_sensitivity \
  --token-ttls 5,15,30,60,120 \
  --revocation-refresh-secs 0,1,2,5 \
  --budget-capacities 20,50,100,200 \
  --loss-profiles balanced,conservative,permissive
```

输出：

- `summary.csv`
- `summary.json`
- 每个 profile 对应的 `jsonl + summary.json`

### 13.3 跑多模型安全效果对照

```bash
python experiments/run_security_compare.py \
  --out-dir results/security_compare \
  --models dbac,rbac,abac,tbac \
  --revocation-refresh-sec 0
```

建议论文里优先取这些列：

- `comparison_case`
- `post_trigger_non_deny_successes`
- `post_trigger_full_successes`
- `post_trigger_constrained_successes`
- `exposure_window_ms`
- `first_block_delay_ms`
- `max_consecutive_non_deny_after_trigger`
- `residual_success_after_revocation`

### 13.4 新增环境变量

Host 侧：

- `TOKEN_TTL_SEC`
- `DBAC_MECHANISM_PROFILE`
- `DBAC_DISABLED_MECHANISMS`
- `DBAC_W_*`
- `DBAC_*_PENALTY`
- `DBAC_MITIGATION_*`

Proxy 侧：

- `REVOCATION_REFRESH_SEC`
- `PROXY_ENABLE_RATE_LIMIT`
- `PROXY_ENABLE_BUDGET`
- `ENFORCE_NATIVE_OBLIGATIONS`
- `BUDGET_RECHARGE_PER_SEC`

这几项都已经接进 `deploy/docker-compose.yml`，脚本里传进去就会真正生效，不是“只改宿主机环境变量、容器里没收到”的假开关。
