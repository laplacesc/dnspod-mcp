// Tencent Cloud DNSPod 2021-03-23 OpenAPI DTOs.

export interface TencentResponseBase {
  RequestId?: string;
  Error?: {
    Code: string;
    Message: string;
  };
}

export interface TencentEnvelope<T extends TencentResponseBase = TencentResponseBase> {
  Response?: T;
}

export interface DomainListItem {
  DomainId: number;
  Name: string;
  Status: string;
  TTL: number;
  CNAMESpeedup?: string;
  DNSStatus?: string;
  Grade: string;
  GradeTitle?: string;
  GroupId?: number;
  RecordCount?: number;
  Remark?: string;
  UpdatedOn?: string;
  CreatedOn?: string;
  EffectiveDNS?: string[];
}

export interface DescribeDomainListResponse extends TencentResponseBase {
  DomainCountInfo?: {
    DomainTotal?: number;
    AllTotal?: number;
    MineTotal?: number;
    ShareTotal?: number;
    VipTotal?: number;
    PauseTotal?: number;
    ErrorTotal?: number;
    LockTotal?: number;
    SpamTotal?: number;
  };
  DomainList?: DomainListItem[];
}

export interface DescribeDomainResponse extends TencentResponseBase {
  DomainInfo?: {
    DomainId: number;
    Domain: string;
    Status: string;
    Grade: string;
    GradeTitle?: string;
    GroupId?: number;
    TTL?: number;
    DNSStatus?: string;
    RecordCount?: number;
    Remark?: string;
    CreatedOn?: string;
    UpdatedOn?: string;
    DnspodNsList?: string[];
    ActualNsList?: string[];
    Owner?: string;
  };
}

export interface CreateDomainResponse extends TencentResponseBase {
  DomainInfo?: {
    Id?: number;
    Domain?: string;
    Punycode?: string;
    GradeNsList?: string[];
  };
}

export interface RecordListItem {
  RecordId: number;
  Name: string;
  Type: string;
  Line: string;
  LineId?: string;
  Value: string;
  TTL: number;
  MX?: number;
  Weight?: number | null;
  Status: string;
  MonitorStatus?: string;
  Remark?: string;
  UpdatedOn?: string;
  DefaultNS?: boolean;
}

export interface DescribeRecordListResponse extends TencentResponseBase {
  RecordCountInfo?: {
    SubdomainCount?: number;
    ListCount?: number;
    TotalCount?: number;
  };
  RecordList?: RecordListItem[];
}

export interface DescribeRecordResponse extends TencentResponseBase {
  RecordInfo?: {
    Id: number;
    SubDomain: string;
    RecordType: string;
    RecordLine: string;
    RecordLineId?: string;
    Value: string;
    TTL: number;
    MX?: number;
    Weight?: number | null;
    Enabled?: number;
    MonitorStatus?: string;
    Remark?: string;
    UpdatedOn?: string;
    DomainId?: number;
  };
}

export interface RecordMutationResponse extends TencentResponseBase {
  RecordId?: number;
}

export interface BatchRecordDetail {
  DetailId?: number;
  Domain?: string;
  DomainId?: number;
  DomainGrade?: string;
  Status?: string;
  Operation?: string;
  ErrMsg?: string;
  RecordList?: Array<{
    RecordId?: number;
    SubDomain?: string;
    RecordType?: string;
    RecordLine?: string;
    Value?: string;
    TTL?: number;
    MX?: number;
    Weight?: number;
    Status?: string;
    Remark?: string;
    Operation?: string;
    ErrMsg?: string;
  }>;
}

export interface BatchRecordResponse extends TencentResponseBase {
  JobId?: number;
  DetailList?: BatchRecordDetail[];
}

export interface AnalyticsPoint {
  DateKey: string;
  HourKey?: number;
  Num: number;
}

export interface DescribeDomainAnalyticsResponse extends TencentResponseBase {
  Info?: {
    Domain?: string;
    StartDate?: string;
    EndDate?: string;
    DnsFormat?: string;
    DnsTotal?: number;
  };
  Data?: AnalyticsPoint[];
  AliasData?: Array<{
    Info?: { Domain?: string; DnsTotal?: number };
    Data?: AnalyticsPoint[];
  }>;
}

export interface DescribeSubdomainAnalyticsResponse extends TencentResponseBase {
  Info?: {
    Domain?: string;
    Subdomain?: string;
    StartDate?: string;
    EndDate?: string;
    DnsFormat?: string;
    DnsTotal?: number;
  };
  Data?: AnalyticsPoint[];
  AliasData?: Array<{
    Info?: { Domain?: string; Subdomain?: string; DnsTotal?: number };
    Data?: AnalyticsPoint[];
  }>;
}

export interface DescribeRecordLineListResponse extends TencentResponseBase {
  LineList?: Array<{ Name: string; LineId: string }>;
  LineGroupList?: Array<{ LineId: string; Name: string; Type?: string; LineList?: string[] }>;
}

export interface DescribeRecordTypeResponse extends TencentResponseBase {
  TypeList?: string[];
}

export interface DescribeDomainGroupListResponse extends TencentResponseBase {
  GroupList?: Array<{ GroupId: number; GroupName: string; Size?: number; GroupType?: string }>;
}
