# DNSPod Remote MCP Server (Cloudflare Workers) _(dnspod-mcp)_

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/laplacesc/dnspod-mcp)
[![standard-readme compliant](https://img.shields.io/badge/readme%20style-standard-brightgreen.svg)](https://github.com/RichardLitt/standard-readme)

在 Cloudflare Workers 上把腾讯云 DNSPod 变成远程 MCP 服务器（OAuth 2.1 + Streamable HTTP）

[English](README.md) | 简体中文

运行在 Cloudflare Workers 上的个人自托管腾讯云 DNSPod 远程 MCP 服务器。基于 TypeScript、`@modelcontextprotocol/sdk` 与 `zod` 构建，内置单人 OAuth 2.1 授权服务器与强一致 SQLite Durable Object（`OAuthStore`），原生支持 Claude、Cursor、Grok 等标准远程 MCP 客户端。

## 目录

- [背景](#背景)
- [安装](#安装)
- [使用](#使用)
- [环境变量与 Secrets](#环境变量与-secrets)
- [API](#api)
- [维护者](#维护者)
- [贡献](#贡献)
- [许可证](#许可证)

## 背景

### 特性

- **标准 MCP 协议栈**：基于 `@modelcontextprotocol/sdk` 的无状态 Streamable HTTP 传输（JSON 响应模式），输出紧凑摘要与 `structuredContent`，`tools/list` 体积精简。
- **自托管 OAuth 2.1 + 强一致存储**：动态客户端注册（带总容量上限）、PKCE `S256`、绑定单次 CSRF Nonce 的授权同意页、RFC 8707 `resource` 校验、HS256 Access JWT（1 小时）、Refresh Token 轮换与重放吊销整条家族链，全部状态存于单 SQLite Durable Object。
- **完整 DNSPod 运维工具集（19 个）**：覆盖域名、单条解析记录、批量解析记录、解析量统计与线路/记录类型/分组元数据查询。
- **高危操作双保险防护**：
  - `READ_ONLY=true` 实时降权所有已签发 Token，仅保留只读工具。
  - `delete_domain` 默认完全隐藏且拒绝执行，仅在设置 `ALLOW_DESTRUCTIVE_DOMAIN_OPS=true` 且传入精确匹配的 `confirm_domain` 时放行。
  - `batch_delete_records` 限制单次最多 2000 条并要求 `confirm_count === record_ids.length`。
- **腾讯云 TC3-HMAC-SHA256 签名客户端**：按 UTC 日期与密钥指纹隔离派生密钥缓存，内置 15 秒超时与结构化错误透传。

## 安装

### 方式一：一键部署到 Cloudflare

点击页面顶部 **Deploy to Cloudflare** 按钮，按引导填入 4 个必需密钥即可完成部署。

### 方式二：CLI 部署

```bash
git clone https://github.com/laplacesc/dnspod-mcp.git
cd dnspod-mcp
npm install

# 写入必需 Secrets
npx wrangler secret put TENCENTCLOUD_SECRET_ID
npx wrangler secret put TENCENTCLOUD_SECRET_KEY
npx wrangler secret put OAUTH_PASSWORD
openssl rand -hex 32 | npx wrangler secret put OAUTH_JWT_SECRET

# 部署
npm run deploy
```

## 使用

将远程 MCP 地址配置为 `https://<your-worker-domain>/mcp`（例如 `https://dnspod-mcp.example.com/mcp`）。客户端通过 `/.well-known/oauth-protected-resource/mcp` 自动发现 OAuth 2.1 端点并打开浏览器授权页；输入 `OAUTH_PASSWORD` 并按需勾选“允许写操作”即可完成连接。

### 本地开发与验证

```bash
cp .env.example .dev.vars   # 填写真实测试凭证
npm run typecheck           # TypeScript 严格模式检查
npm test                    # 运行完整单元测试与集成测试
npm run dev                 # 启动本地 Wrangler 开发服务器
```

## 环境变量与 Secrets

| 名称 | 必需 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `TENCENTCLOUD_SECRET_ID` | 是 | — | 腾讯云 API SecretId（建议 CAM 仅授予 `QcloudDNSPodFullAccess` 或只读策略） |
| `TENCENTCLOUD_SECRET_KEY` | 是 | — | 腾讯云 API SecretKey |
| `OAUTH_PASSWORD` | 是 | — | 授权同意页登录密码（切勿使用 `CHANGE_ME` 等占位符） |
| `OAUTH_JWT_SECRET` | 是 | — | HS256 JWT 签名密钥（至少 32 字符随机串；轮换可立刻作废所有已签发 Token） |
| `READ_ONLY` | 否 | `"false"` | 设为 `"true"` 立刻将全部 Token 降权为只读 |
| `ALLOW_DESTRUCTIVE_DOMAIN_OPS` | 否 | `"false"` | 设为 `"true"` 才开放 `delete_domain` 工具 |
| `ALLOWED_ORIGINS` | 否 | `wrangler.toml` 列表 | 允许带 `Origin` 头调用 `/mcp` 的浏览器来源（逗号分隔，或 `"*"`） |
| `TENCENTCLOUD_REGION` | 否 | 空 | 可选区域请求头，DNSPod 接口不要求 |

## API

### 域名管理（5）

| 工具名 | 权限 | 对应 DNSPod API | 说明 |
| --- | --- | --- | --- |
| `list_domains` | `mcp:read` | `DescribeDomainList` | 列出托管域名（筛选/搜索/分页） |
| `get_domain` | `mcp:read` | `DescribeDomain` | 查询单个域名详情、套餐等级与 NS（`domain` / `domain_id` 二选一） |
| `create_domain` | `mcp:write` | `CreateDomain` | 添加新域名到 DNSPod 托管 |
| `set_domain_status` | `mcp:write` | `ModifyDomainStatus` | 启用或暂停域名解析（自动归一化小写 `enable`/`disable`） |
| `delete_domain` | `mcp:write` + 显式开关 | `DeleteDomain` | 永久删除域名（需 `ALLOW_DESTRUCTIVE_DOMAIN_OPS=true` + `confirm_domain`） |

### 单条解析记录（6）

| 工具名 | 权限 | 对应 DNSPod API | 说明 |
| --- | --- | --- | --- |
| `list_records` | `mcp:read` | `DescribeRecordList` | 查询域名下解析记录（按主机记录、类型、线路、关键字过滤与排序） |
| `get_record` | `mcp:read` | `DescribeRecord` | 按 `record_id` 查询单条记录详情 |
| `create_record` | `mcp:write` | `CreateRecord` | 新增解析记录（自动拦截 FQDN 误传与 MX 缺失优先级） |
| `update_record` | `mcp:write` | `ModifyRecord` | 按 `record_id` 修改解析记录 |
| `set_record_status` | `mcp:write` | `ModifyRecordStatus` | 启用或暂停单条记录（自动归一化大写 `ENABLE`/`DISABLE`） |
| `delete_record` | `mcp:write` | `DeleteRecord` | 按 `record_id` 删除单条解析记录 |

### 批量解析记录（3）

| 工具名 | 权限 | 对应 DNSPod API | 说明 |
| --- | --- | --- | --- |
| `batch_create_records` | `mcp:write` | `CreateRecordBatch` | 跨域名批量创建记录，返回异步任务 `job_id` 与明细 |
| `batch_modify_records` | `mcp:write` | `ModifyRecordBatch` | 批量修改指定记录列表的单个属性 |
| `batch_delete_records` | `mcp:write` + 数量确认 | `DeleteRecordBatch` | 批量删除记录（最多 2000 条，需 `confirm_count === record_ids.length`） |

### 解析量统计与元数据（5）

| 工具名 | 权限 | 对应 DNSPod API | 说明 |
| --- | --- | --- | --- |
| `get_domain_analytics` | `mcp:read` | `DescribeDomainAnalytics` | 查询整域按天/按小时解析量（含真实日历日期与区间校验） |
| `get_subdomain_analytics` | `mcp:read` | `DescribeSubdomainAnalytics` | 查询指定子域名按天/按小时解析量 |
| `list_record_lines` | `mcp:read` | `DescribeRecordLineList` | 查询域名允许的解析线路与线路分组（未传 `domain_grade` 时自动查询） |
| `list_record_types` | `mcp:read` | `DescribeRecordType` | 查询套餐等级允许的记录类型 |
| `list_domain_groups` | `mcp:read` | `DescribeDomainGroupList` | 列出账号下的域名分组 |

## 维护者

[@laplacesc](https://github.com/laplacesc)

## 贡献

有问题请到 [issues](https://github.com/laplacesc/dnspod-mcp/issues) 提出。欢迎提交 PR；提交前请运行 `npm run typecheck` 和 `npm test`。

## 许可证

MIT © zfx-t, laplacesc — 见 [LICENSE](LICENSE)。
