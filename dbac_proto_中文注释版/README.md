# DBAC 原型系统（Host / Proxy / Terminal / PLC）

本仓库为可运行的 DBAC（Downside-Bounded Access Control）原型实现，对齐四节点仿真架构：

- **Host（控制面）**：PAP/PDP/AA —— 选择策略上界 B、选择机制组合 M、构造/验证证据 π、计算最坏净损失上界 U，并签发短期 token。
- **Proxy（数据面）**：PEP —— 校验 token/撤销、执行限速与预算、执行降质（ExportWindow）等机制，然后转发到 PLC，并输出 JSONL 审计日志。
- **Terminal（终端）**：HMI/客户端 —— 发起请求，也可运行压测脚本。
- **PLC（仿真）**：业务模拟 —— 遥测读取、窗口导出、写采样配置。

> 说明：本 demo 版本 token 为 JSON 字符串（便于跑通链路），工程/论文强化版建议替换为 **签名 JWT（EdDSA）**，以支持 Proxy 离线验真。

---

## 1. 快速启动（docker compose 单机演示）

### 1.1 生成 Ed25519 密钥
```bash
python tools/generate_keys.py
```

会输出两行环境变量，请复制并导出：
```bash
export HOST_SIGN_SK_B64=...
export HOST_VERIFY_VK_B64=...
```

### 1.2 启动 Host / Proxy / PLC
```bash
cd deploy
docker compose up
```

### 1.3 运行 Terminal 客户端
在另一终端运行（可在同一台机器）：
```bash
pip install -r requirements.txt
python terminal/client.py
```

---

## 2. 日志与实验分析

Proxy 会写入 JSONL 审计日志到容器卷：`/var/log/dbac_proxy.jsonl`。

你可以将该文件复制出来后执行：
```bash
python experiments/analyze.py /path/to/dbac_proxy.jsonl
```

---

## 3. 常见问题

1) 如果 Host 返回 `HostKeysNotConfigured`：说明你没有正确导出 `HOST_SIGN_SK_B64` / `HOST_VERIFY_VK_B64`。  
2) 如果想看撤销效果：先拿到 token（由 Proxy 自动向 Host 申请），对 token 做 sha256 后调用 Host `/revoke`，随后重放请求会触发 `TokenRevoked`。  
3) ExportWindow 默认会在 Proxy 侧进行“降质”：仅返回 `features`，用于体现机制的可执行性。

