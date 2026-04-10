# REST API 设计（简化版，便于论文复现）

本文件给出各节点暴露的最小 REST API 契约。完整的接口字段请参见 `common/models.py`。

## 1. Host（PAP/PDP/AA） API

- `GET /v1/health`
- `GET /v1/rbac/users/{subject_id}`
- `PUT /v1/rbac/users/{subject_id}`：设置 subject 的角色集合
- `GET /v1/policies`：返回策略原始定义（DSL JSON）
- `PUT /v1/policies`：整体覆盖策略集（用于实验可复现）
- `POST /v1/policies/compile`：编译策略，返回 policy_version，并返回冲突对列表
- `GET /v1/policy-bundle`：获取编译后的策略包（索引+字节码+依赖图+版本）
- `POST /v1/revocations`：添加撤销项（subject/token/object 等），返回 revocation_version
- `GET /v1/revocations`：获取撤销列表与版本
- `POST /v1/attributes/snapshot`：设置/更新属性快照（用于实验注入）
- `GET /v1/attributes/snapshot?subject_id=...&object_id=...`：返回 ctx_snapshot（含 TTL/ts/version）
- `POST /v1/jit/token`：签发工单/JIT 令牌（HMAC），用于临时授权窗口

## 2. Proxy（PEP） API

- `GET /v1/health`
- `POST /v1/scada/req`：Terminal 调用入口；PEP 判决后在允许时转发 PLC
- `POST /v1/admin/refresh`：手动触发从 Host 拉取最新策略包/撤销列表
- `GET /v1/admin/state`：返回缓存命中率、版本号等观测信息

## 3. PLC API（模拟）

- `GET /v1/health`
- `POST /v1/plc/execute`：执行 op（read/write/admin），模拟点位与状态变化
