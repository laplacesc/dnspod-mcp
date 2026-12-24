# DNSPod Remote MCP Server (Cloudflare Workers) _(dnspod-mcp)_

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/laplacesc/dnspod-mcp)
[![standard-readme compliant](https://img.shields.io/badge/readme%20style-standard-brightgreen.svg)](https://github.com/RichardLitt/standard-readme)

Turn Tencent DNSPod into a remote MCP server on Cloudflare Workers (OAuth 2.1 + Streamable HTTP)

English | [简体中文](README.zh.md)

A personal, self-hosted remote MCP server for Tencent Cloud DNSPod, running on Cloudflare Workers. Built with TypeScript, `@modelcontextprotocol/sdk` and `zod`, with a built-in single-user OAuth 2.1 authorization server and a strongly consistent SQLite Durable Object (`OAuthStore`). It natively supports standard remote MCP clients such as Claude, Cursor and Grok.

## Table of Contents

- [Background](#background)
- [Install](#install)
- [Usage](#usage)
- [Environment variables and Secrets](#environment-variables-and-secrets)
- [API](#api)
- [Maintainers](#maintainers)
- [Contributing](#contributing)
- [License](#license)

## Background

### Features

- **Standard MCP protocol stack**: stateless Streamable HTTP transport (JSON response mode) based on `@modelcontextprotocol/sdk`, returning compact summaries and `structuredContent`, with a lean `tools/list` payload.
- **Self-hosted OAuth 2.1 + strongly consistent storage**: dynamic client registration (with a total capacity limit), PKCE `S256`, an authorization consent page bound to a single-use CSRF nonce, RFC 8707 `resource` validation, HS256 access JWTs (1 hour), and refresh token rotation with revocation of the whole token family on replay. All state is stored in a single SQLite Durable Object.
- **Complete DNSPod operations toolset (19 tools)**: covers domains, single DNS records, batch DNS records, query volume analytics, and metadata queries for record lines, record types and groups.
- **Two layers of protection for high-risk operations**:
  - `READ_ONLY=true` downgrades all issued tokens in real time, keeping only the read-only tools.
  - `delete_domain` is completely hidden and refuses to execute by default. It is allowed only when `ALLOW_DESTRUCTIVE_DOMAIN_OPS=true` is set and an exactly matching `confirm_domain` is passed.
  - `batch_delete_records` is limited to at most 2000 records per call and requires `confirm_count === record_ids.length`.
- **Tencent Cloud TC3-HMAC-SHA256 signing client**: caches derived keys isolated by UTC date and secret fingerprint, with a built-in 15-second timeout and structured error pass-through.

## Install

### Option 1: One-click deploy to Cloudflare

Click the **Deploy to Cloudflare** button at the top of the page and fill in the 4 required secrets as prompted to complete the deployment.

### Option 2: CLI deployment

```bash
git clone https://github.com/laplacesc/dnspod-mcp.git
cd dnspod-mcp
npm install

# Write the required Secrets
npx wrangler secret put TENCENTCLOUD_SECRET_ID
npx wrangler secret put TENCENTCLOUD_SECRET_KEY
npx wrangler secret put OAUTH_PASSWORD
openssl rand -hex 32 | npx wrangler secret put OAUTH_JWT_SECRET

# Deploy
npm run deploy
```

## Usage

Configure the remote MCP address as `https://<your-worker-domain>/mcp` (for example `https://dnspod-mcp.example.com/mcp`). The client discovers the OAuth 2.1 endpoints automatically through `/.well-known/oauth-protected-resource/mcp` and opens the authorization page in a browser; enter `OAUTH_PASSWORD` and, if needed, check "Allow write operations" (允许写操作) to finish connecting.

### Local development and verification

```bash
cp .env.example .dev.vars   # Fill in real test credentials
npm run typecheck           # TypeScript strict mode check
npm test                    # Run the full unit and integration tests
npm run dev                 # Start the local Wrangler dev server
```

## Environment variables and Secrets

| Name | Required | Default | Description |
| --- | --- | --- | --- |
| `TENCENTCLOUD_SECRET_ID` | Yes | — | Tencent Cloud API SecretId (recommended: grant only `QcloudDNSPodFullAccess` or a read-only policy in CAM) |
| `TENCENTCLOUD_SECRET_KEY` | Yes | — | Tencent Cloud API SecretKey |
| `OAUTH_PASSWORD` | Yes | — | Login password for the authorization consent page (never use placeholders such as `CHANGE_ME`) |
| `OAUTH_JWT_SECRET` | Yes | — | HS256 JWT signing key (random string of at least 32 characters; rotating it immediately invalidates all issued tokens) |
| `READ_ONLY` | No | `"false"` | Set to `"true"` to immediately downgrade all tokens to read-only |
| `ALLOW_DESTRUCTIVE_DOMAIN_OPS` | No | `"false"` | The `delete_domain` tool is exposed only when set to `"true"` |
| `ALLOWED_ORIGINS` | No | `wrangler.toml` list | Browser origins allowed to call `/mcp` with an `Origin` header (comma-separated, or `"*"`) |
| `TENCENTCLOUD_REGION` | No | empty | Optional region request header; not required by the DNSPod API |

## API

### Domain management (5)

| Tool | Scope | DNSPod API | Description |
| --- | --- | --- | --- |
| `list_domains` | `mcp:read` | `DescribeDomainList` | List hosted domains (filter/search/paginate) |
| `get_domain` | `mcp:read` | `DescribeDomain` | Get a single domain's details, plan grade and NS (either `domain` or `domain_id`) |
| `create_domain` | `mcp:write` | `CreateDomain` | Add a new domain to DNSPod hosting |
| `set_domain_status` | `mcp:write` | `ModifyDomainStatus` | Enable or pause DNS resolution for a domain (auto-normalizes to lowercase `enable`/`disable`) |
| `delete_domain` | `mcp:write` + explicit switch | `DeleteDomain` | Permanently delete a domain (requires `ALLOW_DESTRUCTIVE_DOMAIN_OPS=true` + `confirm_domain`) |

### Single DNS records (6)

| Tool | Scope | DNSPod API | Description |
| --- | --- | --- | --- |
| `list_records` | `mcp:read` | `DescribeRecordList` | List a domain's DNS records (filter and sort by host record, type, line, keyword) |
| `get_record` | `mcp:read` | `DescribeRecord` | Get a single record's details by `record_id` |
| `create_record` | `mcp:write` | `CreateRecord` | Add a DNS record (automatically blocks a mistakenly passed FQDN and MX without priority) |
| `update_record` | `mcp:write` | `ModifyRecord` | Modify a DNS record by `record_id` |
| `set_record_status` | `mcp:write` | `ModifyRecordStatus` | Enable or pause a single record (auto-normalizes to uppercase `ENABLE`/`DISABLE`) |
| `delete_record` | `mcp:write` | `DeleteRecord` | Delete a single DNS record by `record_id` |

### Batch DNS records (3)

| Tool | Scope | DNSPod API | Description |
| --- | --- | --- | --- |
| `batch_create_records` | `mcp:write` | `CreateRecordBatch` | Batch-create records across domains, returning an async task `job_id` and details |
| `batch_modify_records` | `mcp:write` | `ModifyRecordBatch` | Batch-modify a single attribute of a given list of records |
| `batch_delete_records` | `mcp:write` + count confirmation | `DeleteRecordBatch` | Batch-delete records (at most 2000, requires `confirm_count === record_ids.length`) |

### Query analytics and metadata (5)

| Tool | Scope | DNSPod API | Description |
| --- | --- | --- | --- |
| `get_domain_analytics` | `mcp:read` | `DescribeDomainAnalytics` | Get daily/hourly query volume for a whole domain (with real calendar date and range validation) |
| `get_subdomain_analytics` | `mcp:read` | `DescribeSubdomainAnalytics` | Get daily/hourly query volume for a given subdomain |
| `list_record_lines` | `mcp:read` | `DescribeRecordLineList` | List the record lines and line groups allowed for a domain (looked up automatically when `domain_grade` is not passed) |
| `list_record_types` | `mcp:read` | `DescribeRecordType` | List the record types allowed for a plan grade |
| `list_domain_groups` | `mcp:read` | `DescribeDomainGroupList` | List the domain groups under the account |

## Maintainers

[@laplacesc](https://github.com/laplacesc)

## Contributing

Questions are welcome in the [issues](https://github.com/laplacesc/dnspod-mcp/issues). Pull requests are accepted; please run `npm run typecheck` and `npm test` before submitting.

## License

MIT © zfx-t, laplacesc — see [LICENSE](LICENSE).
