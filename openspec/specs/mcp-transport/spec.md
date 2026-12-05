# mcp-transport Specification

## Purpose

提供基于无状态 Streamable HTTP 的 MCP 接入层，负责 Origin 校验、Bearer 鉴权、按权限过滤工具可见性、实时只读降权以及返回结构化工具结果。

## Requirements

### Requirement: Streamable HTTP Endpoint and Origin Validation
The system SHALL serve MCP requests at `/mcp` over stateless Streamable HTTP JSON responses and enforce `Origin` allowlisting when an `Origin` header is present.

#### Scenario: Disallowed Origin is rejected
- **WHEN** a request to `/mcp` includes an `Origin` header that is neither same-origin nor listed in `ALLOWED_ORIGINS`
- **THEN** the server SHALL reject the request with HTTP 403

#### Scenario: Non-POST methods on stateless MCP endpoint
- **WHEN** a client sends a `GET` or `DELETE` request to `/mcp`
- **THEN** the server SHALL respond according to stateless Streamable HTTP semantics with HTTP 405

### Requirement: Bearer Token Scope and Real-Time Read-Only Filtering
The system SHALL authenticate `/mcp` requests via Bearer JWT, validate token audience against the `/mcp` resource URL, and intersect token scopes with live `READ_ONLY` configuration before registering or invoking tools.

#### Scenario: Read-only token hides write tools
- **WHEN** a token with only `mcp:read` calls `tools/list`
- **THEN** the server SHALL return only read-only tools and exclude all write and destructive tools

#### Scenario: Live READ_ONLY flag downgrades existing write tokens
- **WHEN** `READ_ONLY` is set to `true` and a previously issued token carrying `mcp:write` calls `tools/list` or `tools/call` for a write tool
- **THEN** `tools/list` SHALL omit write tools and `tools/call` for any write tool SHALL fail

### Requirement: Token-Efficient Tool Metadata and Structured Outputs
The system SHALL publish concise tool descriptions and Zod-derived JSON schemas on `tools/list` and return both compact summary text and `structuredContent` on successful `tools/call` responses.

#### Scenario: Tool execution returns structured content and summary text
- **WHEN** an authenticated client invokes any DNSPod tool successfully
- **THEN** the MCP result SHALL include `content` with concise summary text and `structuredContent` with compact normalized data without verbose indentation padding

#### Scenario: Domain tool validation errors return MCP tool error
- **WHEN** a tool invocation fails input validation or upstream DNSPod validation
- **THEN** the MCP result SHALL set `isError: true` with an actionable error message and error code
