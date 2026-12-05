# oauth-authorization Specification

## Purpose

为单人自托管的远程 MCP 服务提供符合 OAuth 2.1 与 PKCE S256 规范的授权、动态客户端注册、令牌签发轮换与防暴力破解保护能力。

## Requirements

### Requirement: OAuth Discovery Metadata
The system SHALL expose OAuth 2.1 authorization server metadata at `/.well-known/oauth-authorization-server` and path-scoped protected resource metadata at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`.

#### Scenario: Client fetches protected resource metadata for MCP endpoint
- **WHEN** an unauthenticated client requests `/.well-known/oauth-protected-resource/mcp`
- **THEN** the response SHALL return HTTP 200 with JSON containing the `/mcp` resource identifier, authorization server URL, supported bearer method, and supported scopes `mcp:read` and `mcp:write`

#### Scenario: Protected endpoint rejects unauthenticated request
- **WHEN** a client sends a request to `/mcp` without a valid Bearer token
- **THEN** the response SHALL return HTTP 401 with a `WWW-Authenticate` header pointing `resource_metadata` to `/.well-known/oauth-protected-resource/mcp`

### Requirement: Dynamic Client Registration with Capacity Limits
The system SHALL support OAuth dynamic client registration at `/register` using HTTPS or localhost redirect URIs and enforce a bounded total client capacity.

#### Scenario: Valid client registration
- **WHEN** a client posts valid registration metadata with allowed redirect URIs (`https://` or loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]`)
- **THEN** the server SHALL issue a unique `client_id` and persist the client within the registration cap

#### Scenario: Registration rejects invalid redirect URI or exceeded capacity
- **WHEN** a client submits a non-HTTPS non-loopback redirect URI or total registered clients reach the configured maximum capacity and eviction policy denies new entries
- **THEN** the server SHALL reject registration with HTTP 400 or HTTP 429 and a structured OAuth error payload

### Requirement: Authorization Consent with CSRF Protection
The system SHALL serve an HTML authorization form on `GET /authorize` with a bound single-use CSRF nonce and validate password, CSRF nonce, and scope constraints on `POST /authorize`.

#### Scenario: Valid authorization submission
- **WHEN** the user submits the correct administrator password, a valid unconsumed CSRF nonce bound to the authorization request, and allowed scopes on `POST /authorize`
- **THEN** the server SHALL consume the CSRF nonce, issue a short-lived single-use authorization code bound to the PKCE challenge, client, redirect URI, and resource, and redirect to the client's `redirect_uri`

#### Scenario: Missing or replayed CSRF nonce
- **WHEN** a `POST /authorize` request omits the CSRF nonce or submits an already consumed or expired nonce
- **THEN** the server SHALL reject the request with HTTP 403 without checking or consuming authorization codes

#### Scenario: Read-only mode restricts granted scopes
- **WHEN** `READ_ONLY` mode is enabled during authorization
- **THEN** the granted scopes SHALL exclude `mcp:write` regardless of requested scopes

### Requirement: Token Issuance, PKCE Verification, and Resource Binding
The system SHALL verify PKCE `S256` code verifiers, client ownership, redirect URI, and RFC 8707 `resource` parameters on `POST /token`.

#### Scenario: Authorization code exchange succeeds
- **WHEN** a client submits `grant_type=authorization_code` with matching `code`, `client_id`, `redirect_uri`, valid PKCE `code_verifier`, and matching optional `resource`
- **THEN** the server SHALL atomically consume the authorization code and return an access token and rotating refresh token

#### Scenario: Mismatched resource on token request
- **WHEN** a client supplies a `resource` parameter on `POST /token` that differs from the resource bound to the authorization code or refresh token, or does not match the server's `/mcp` resource URL
- **THEN** the server SHALL return HTTP 400 with `error=invalid_target`

### Requirement: Refresh Token Rotation, Ownership Check, and Replay Revocation
The system SHALL verify `client_id` ownership before consuming a refresh token, rotate refresh tokens on every use, and revoke the entire token family if a rotated token is replayed or revoked.

#### Scenario: Cross-client refresh attempt is rejected without consuming victim token
- **WHEN** client B presents a valid refresh token belonging to client A
- **THEN** the server SHALL reject the request with `invalid_grant` and SHALL NOT consume or delete client A's active refresh token

#### Scenario: Replay of rotated refresh token revokes token family
- **WHEN** an already rotated refresh token is presented again to `POST /token`
- **THEN** the server SHALL reject the request with `invalid_grant` and invalidate the current active refresh token in that family

#### Scenario: Revocation invalidates active family member
- **WHEN** a client submits a valid or previously rotated refresh token belonging to that client to `POST /revoke`
- **THEN** the server SHALL mark or remove the active refresh token in that family and return HTTP 200

### Requirement: Brute-Force Rate Limiting and Request Size Enforcement
The system SHALL enforce per-client and global rate limits on `/authorize` and `/register`, enforce exact UTF-8 byte limits on incoming JSON and form bodies, and fail closed when required secrets are missing or placeholders.

#### Scenario: Oversized UTF-8 request body is rejected
- **WHEN** a client sends a JSON or form body whose UTF-8 byte length exceeds the configured limit
- **THEN** the server SHALL reject the request with HTTP 413 based on actual byte count rather than string code-unit length

#### Scenario: Missing or placeholder configuration blocks auth and MCP endpoints
- **WHEN** `OAUTH_PASSWORD`, `OAUTH_JWT_SECRET`, `TENCENTCLOUD_SECRET_ID`, or `TENCENTCLOUD_SECRET_KEY` is missing, empty, or contains a placeholder prefix such as `CHANGE_ME`
- **THEN** auth and MCP endpoints SHALL return HTTP 503 with a configuration error message while `/health` remains accessible
