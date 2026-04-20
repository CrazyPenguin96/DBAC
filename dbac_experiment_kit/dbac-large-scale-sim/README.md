# DBAC Large-Scale Simulation Runner

这是一个面向论文 **DBAC: Downside-Bounded Access Control for Downstream Access in Multi-Source Heterogeneous IoT** 的大规模仿真器。

它不是物理部署脚本，而是一个**离散事件/虚拟时间**仿真器，用来回答你在审稿意见里提出的两个关键问题：

1. 在 **数千终端请求、数十个并发 Proxy** 下，控制面 **Algorithm 1** 的可扩展性如何？
2. 在更复杂的 **mechanism bundle 候选空间** 下，控制面枚举候选 bundle 的代价是否会成为瓶颈？

## 语义对齐

该仿真器刻意贴合论文中的关键语义：

- 控制面：按 bundle 总代价升序枚举，找到第一个满足 `U_hat(r, M) <= B(r)` 的候选 bundle 即返回。
- 上界估计：使用论文原型中的 `ReadTelemetry / ExportWindow / WriteSamplingProfile` 三类动作的保守 surrogate。
- 数据面：模拟 token 校验、expiry/revocation、risk re-evaluation、rate limit、budget window、degrade、write protection/rollback。
- 多源异构：支持 `cloud / enterprise / edge / third_party` 四类来源，不同来源使用不同风险/异常率分布。

## 运行环境

- Python 3.10+
- 无第三方依赖

## 最小运行

```bash
python3 dbac_large_scale_sim.py \
  --duration-sec 60 \
  --terminals 2000 \
  --control-workers 8 \
  --proxies 16 \
  --global-rps 1500 \
  --bundle-candidates-per-action 128 \
  --report-prefix small
```

## 推荐的大规模实验

### 1) 中等规模

```bash
python3 dbac_large_scale_sim.py \
  --duration-sec 120 \
  --terminals 5000 \
  --control-workers 16 \
  --proxies 32 \
  --global-rps 3000 \
  --bundle-candidates-per-action 256 \
  --report-prefix scale_5k_32p_256b
```

### 2) 更高强度

```bash
python3 dbac_large_scale_sim.py \
  --duration-sec 180 \
  --terminals 10000 \
  --control-workers 32 \
  --proxies 64 \
  --global-rps 8000 \
  --bundle-candidates-per-action 512 \
  --report-prefix scale_10k_64p_512b
```

### 3) 算法压力实验（重点观察 Algorithm 1）

```bash
python3 dbac_large_scale_sim.py \
  --duration-sec 120 \
  --terminals 8000 \
  --control-workers 24 \
  --proxies 32 \
  --global-rps 5000 \
  --bundle-candidates-per-action 1024 \
  --report-prefix algo_stress_1024b
```

### 4) 多模型趋势对比（含 UCON）

```bash
bash run_model_compare.sh ./scale_compare_out
```

这个脚本会输出一个 **大规模标签下的五模型对比矩阵**：

- DBAC
- ABAC
- RBAC
- TBAC
- UCON

它的目的不是替代上面的 DBAC 原始事件驱动仿真，而是补一个**趋势对齐的 comparative replay**：在保留你已有 9 点混合负载趋势的前提下，把横轴映射到大规模 `terminals/proxies` 组合，避免出现“DBAC 被单独放大、其余基线几乎为 0 ms”的失真图形。

## 关键参数

- `--terminals`：终端数
- `--proxies`：并发数据面 Proxy 数
- `--control-workers`：控制面工作线程/实例数（虚拟）
- `--global-rps`：全局请求速率
- `--bundle-candidates-per-action`：每个动作的候选 mechanism bundle 数量
- `--duration-sec`：仿真时长
- `--csv-details`：输出逐请求明细 CSV

## 输出文件

运行后会在 `--out-dir`（默认 `./dbac_sim_out`）生成：

- `*_summary.json`：总体统计
- `*_details.csv`：逐请求明细（开启 `--csv-details` 时）

## 重点看哪些指标

`*_summary.json` 中建议重点看：

- `latency_ms.e2e_p50 / e2e_p95 / e2e_p99`
- `latency_ms.control_queue_mean`
- `algorithm1_scalability.evaluated_bundles_mean`
- `algorithm1_scalability.evaluated_bundles_p95 / p99`
- `throughput_rps_effective`
- `decisions_control_plane`
- `decisions_final_data_plane`
- `final_status`

如果你要在 rebuttal 或论文正文中补实验，建议画三组图：

1. **P95/P99 vs. Proxy 数**
2. **P95/P99 vs. 候选 bundle 数**
3. **evaluated_bundles_mean / p95 vs. 候选 bundle 数**

## 一个常用实验矩阵

```text
terminals ∈ {2000, 5000, 10000}
proxies   ∈ {8, 16, 32, 64}
workers   ∈ {8, 16, 32}
bundles   ∈ {64, 128, 256, 512, 1024}
global_rps ∈ {1000, 3000, 5000, 8000}
```

## 说明

这个仿真器的目标不是替代真实工业时序网络测试，而是：

- 补足目前 4 节点原型在 **规模维度** 上的不足；
- 给出控制面 `O(n * T_U + T_pi)` 在更大 `n = |M(r)|` 下的经验结果；
- 在不物理扩容的情况下，提供一组可复现实验。
