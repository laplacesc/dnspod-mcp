# dnspod-tools Specification

## Purpose

提供 19 个语义化命名的 DNSPod 域名、解析记录、批量操作与统计元数据运维工具，包含强校验参数约束、紧凑结构化输出及高危操作双保险防护。

## Requirements

### Requirement: Domain Lifecycle Tools
The system SHALL expose `list_domains`, `get_domain`, `create_domain`, `set_domain_status`, and `delete_domain` with semantic inputs and normalized outputs.

#### Scenario: List and inspect domains
- **WHEN** an authorized client calls `list_domains` or `get_domain` (accepting either `domain` or `domain_id`)
- **THEN** the tool SHALL call `DescribeDomainList` or `DescribeDomain` and return normalized domain metadata and pagination summary

#### Scenario: Domain status update normalizes lowercase status
- **WHEN** a client calls `set_domain_status` with `status` set to `"enable"` or `"disable"` (case-insensitive) and `domain` or `domain_id`
- **THEN** the tool SHALL invoke `ModifyDomainStatus` with lowercase `"enable"` or `"disable"`

### Requirement: Single Record Management Tools
The system SHALL expose `list_records`, `get_record`, `create_record`, `update_record`, `set_record_status`, and `delete_record` covering full single-record CRUD and enable/disable control.

#### Scenario: Record status update normalizes uppercase status
- **WHEN** a client calls `set_record_status` with `status` set to `"enable"` or `"disable"` (case-insensitive)
- **THEN** the tool SHALL invoke `ModifyRecordStatus` with uppercase `"ENABLE"` or `"DISABLE"`

#### Scenario: Record creation and update require MX priority when type is MX
- **WHEN** a client calls `create_record` or `update_record` with `record_type: "MX"` and omits `mx`
- **THEN** schema validation SHALL fail before calling the upstream API

### Requirement: Batch Record Operation Tools
The system SHALL expose `batch_create_records`, `batch_modify_records`, and `batch_delete_records` mapped to DNSPod batch APIs and returning asynchronous `job_id` and `details`.

#### Scenario: Batch create or modify records
- **WHEN** a client calls `batch_create_records` or `batch_modify_records` with valid non-empty target lists and changes
- **THEN** the tool SHALL invoke `CreateRecordBatch` or `ModifyRecordBatch` and return normalized `job_id` and per-domain task status details

#### Scenario: Batch modify validates MX when changing record type to MX
- **WHEN** a client calls `batch_modify_records` with `change: "record_type"` and `change_to: "MX"` without supplying `mx`
- **THEN** validation SHALL reject the request with an explicit error requiring `mx`

### Requirement: Analytics and Metadata Discovery Tools
The system SHALL expose `get_domain_analytics`, `get_subdomain_analytics`, `list_record_lines`, `list_record_types`, and `list_domain_groups` for traffic diagnostics and valid parameter discovery.

#### Scenario: Analytics tools validate date format and ordering
- **WHEN** a client calls `get_domain_analytics` or `get_subdomain_analytics` with an invalid calendar date or `start_date > end_date`
- **THEN** validation SHALL reject the call before sending an upstream request

#### Scenario: Metadata tools query allowed lines, types, and domain groups
- **WHEN** a client calls `list_record_lines`, `list_record_types`, or `list_domain_groups`
- **THEN** the tool SHALL invoke `DescribeRecordLineList`, `DescribeRecordType`, or `DescribeDomainGroupList` and return compact normalized lists

### Requirement: Domain Identifier Pair and Subdomain Sanitization
Every tool accepting a domain target SHALL require at least one of `domain` or `domain_id`, prioritize `domain_id` when both are given, and reject accidental full FQDNs in `subdomain`.

#### Scenario: Both domain and domain_id omitted
- **WHEN** a tool requiring a domain target receives neither `domain` nor `domain_id`
- **THEN** validation SHALL fail with a clear message requiring at least one identifier

#### Scenario: Full FQDN passed as subdomain is rejected
- **WHEN** a client passes a `subdomain` ending with the target `domain` (such as `www.example.com` for `domain: "example.com"`)
- **THEN** validation SHALL reject it and instruct the caller to pass only the host label (such as `www` or `@`)

### Requirement: Destructive Operations Two-Layer Guard
The system SHALL protect `delete_domain` and `batch_delete_records` with explicit confirmation inputs and an environment gate for domain deletion.

#### Scenario: Domain deletion blocked when environment switch is disabled
- **WHEN** `ALLOW_DESTRUCTIVE_DOMAIN_OPS` is not `"true"`
- **THEN** `delete_domain` SHALL be hidden from `tools/list` and any direct `tools/call` to `delete_domain` SHALL be rejected

#### Scenario: Domain deletion requires exact domain confirmation
- **WHEN** `ALLOW_DESTRUCTIVE_DOMAIN_OPS` is `"true"` and `delete_domain` is called with `confirm_domain` not strictly equal to the target domain name
- **THEN** the tool SHALL reject the operation without calling `DeleteDomain`

#### Scenario: Batch record deletion requires matching confirmation count
- **WHEN** `batch_delete_records` is called with `record_ids` whose length does not match `confirm_count` (or exceeds 2000 items)
- **THEN** validation SHALL reject the operation without calling `DeleteRecordBatch`
