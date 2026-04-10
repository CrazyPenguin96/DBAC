# 部署与 ns-3 对接说明（建议做法）

## 1. 真实四节点部署

- Host（Ubuntu VM）：运行 `python -m host.app ...`
- Proxy（Docker）：运行 `python -m proxy.app ...` 或构建镜像运行
- Terminal（树莓派）：运行 `python -m terminal.client ...`
- PLC（树莓派）：运行 `python -m plc.server ...`

## 2. ns-3 接入模式（推荐：TAP/桥接）

为了让真实节点产生的流量“经过 ns-3”，常用做法是：
1) 在宿主机创建 TAP 设备，并将其桥接到一个 Linux bridge；
2) ns-3 使用 TapBridge 将仿真节点与 TAP 设备连接；
3) 将真实节点的默认网关/路由指向 bridge，确保 Terminal->Proxy 或 Proxy->PLC 的路径经过 ns-3。

你可以在 ns-3 中对链路设置：
- RTT：通过 Delay/Propagation 设置
- 丢包：ErrorModel
- 队列：QueueDisc
- 背景流量：额外应用产生 UDP/TCP 流量

本仓库不内置 ns-3 脚本，因为不同版本与拓扑差异较大；但你只需确保：
- Terminal 的请求发往 Proxy
- Proxy 再发往 PLC
且两段链路中的至少一段可由 ns-3 精确控制（E1/E4/F3 依赖网络注入尤为明显）。

## 3. 端口约定（可改）

- Host: 18000
- Proxy: 18050
- PLC : 18080

## 4. Docker 化 Proxy

见 `proxy/docker/Dockerfile`。

