# dnspod-api-client Specification

## Purpose

提供面向 Cloudflare Workers 运行时的腾讯云 DNSPod `2021-03-23` OpenAPI 客户端，负责 TC3-HMAC-SHA256 请求签名、按凭证和日期隔离的派生密钥缓存、超时控制与统一错误映射。

## Requirements

### Requirement: TC3-HMAC-SHA256 Signing and Credential-Scoped Key Cache
The client SHALL sign every request to `dnspod.tencentcloudapi.com` using Tencent Cloud API v3 (`TC3-HMAC-SHA256`) and scope any cached derived signing key to both the UTC date (`YYYY-MM-DD`) and credential identity.

#### Scenario: Signed request headers and canonical payload
- **WHEN** the client invokes a DNSPod action with JSON payload and credentials
- **THEN** the outgoing HTTPS POST request SHALL include valid `Authorization` (`TC3-HMAC-SHA256`), `X-TC-Action`, `X-TC-Version: 2021-03-23`, `X-TC-Timestamp`, and `Content-Type: application/json; charset=utf-8` headers

#### Scenario: Credential rotation invalidates previous cached signing key
- **WHEN** two requests in the same isolate on the same UTC date use different `secretId` or `secretKey` values
- **THEN** the client SHALL NOT reuse a derived signing key from the previous credential pair

### Requirement: Request Timeout and Upstream Error Mapping
The client SHALL enforce a bounded request timeout via `AbortSignal` and translate HTTP failures, invalid JSON, and Tencent Cloud `Response.Error` payloads into structured domain errors carrying `code`, `message`, and `requestId`.

#### Scenario: Upstream Tencent Cloud error response
- **WHEN** DNSPod returns HTTP 200 containing `Response.Error` with `Code` and `Message`
- **THEN** the client SHALL throw a structured error preserving `Code`, `Message`, and `Response.RequestId`

#### Scenario: Upstream timeout or non-JSON failure
- **WHEN** the upstream request exceeds the configured timeout or returns a non-JSON / non-2xx HTTP response
- **THEN** the client SHALL abort cleanly and surface a deterministic client error without leaking credentials
