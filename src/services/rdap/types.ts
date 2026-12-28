/**
 * @fileoverview RDAP service domain types — raw upstream shapes and normalized outputs.
 * @module services/rdap/types
 */

// ─── Raw RDAP upstream types ─────────────────────────────────────────────────

/** jCard properties (RFC 7095): name, parameters, value type and one or more values. */
export type VCard = [string, Record<string, unknown>, string, unknown, ...unknown[]][];

/** Raw RDAP entity object */
export interface RdapEntity {
  entities?: RdapEntity[];
  handle?: string;
  objectClassName?: string;
  publicIds?: Array<{ type: string; identifier: string }>;
  redacted?: Array<{
    name?: { type?: string; description?: string };
    prePath?: string;
    postPath?: string;
  }>;
  remarks?: Array<{ title?: string; description?: string[] }>;
  roles?: string[];
  status?: string[];
  vcardArray?: ['vcard', VCard];
}

/** Raw RDAP event object */
export interface RdapEvent {
  eventAction: string;
  eventDate: string;
}

/** Raw RDAP nameserver object */
export interface RdapNameserver {
  ldhName?: string;
  unicodeName?: string;
}

/** Raw RDAP link object */
export interface RdapLink {
  href?: string;
  rel?: string;
  type?: string;
}

/** Raw RDAP domain response */
export interface RdapDomainRaw {
  entities?: RdapEntity[];
  events?: RdapEvent[];
  handle?: string;
  ldhName?: string;
  links?: RdapLink[];
  nameservers?: RdapNameserver[];
  objectClassName?: string;
  port43?: string;
  redacted?: Array<{
    name?: { type?: string; description?: string };
    prePath?: string;
    postPath?: string;
  }>;
  remarks?: Array<{ description: string[] }>;
  secureDNS?: {
    delegationSigned?: boolean;
    zoneSigned?: boolean;
  };
  status?: string[];
  unicodeName?: string;
}

/** Raw RDAP IP network response */
export interface RdapIpNetworkRaw {
  cidr0_cidrs?: Array<{ v4prefix?: string; v6prefix?: string; length?: number }>;
  country?: string;
  endAddress?: string;
  entities?: RdapEntity[];
  events?: RdapEvent[];
  handle?: string;
  ipVersion?: string;
  links?: RdapLink[];
  name?: string;
  objectClassName?: string;
  parentHandle?: string;
  remarks?: RdapEntity['remarks'];
  startAddress?: string;
  type?: string;
}

/** Raw RDAP autnum (ASN) response */
export interface RdapAutnumRaw {
  country?: string;
  endAutnum?: number;
  entities?: RdapEntity[];
  events?: RdapEvent[];
  handle?: string;
  links?: RdapLink[];
  name?: string;
  objectClassName?: string;
  remarks?: RdapEntity['remarks'];
  startAutnum?: number;
  type?: string;
}

// ─── Normalized output types ──────────────────────────────────────────────────

/** Which directory selected the registry server. */
export type RdapRoute = 'iana' | 'registry';

/** Normalized domain registration record */
export interface NormalizedDomain {
  coverage_note?: string;
  created_date?: string;
  dnssec_signed: boolean | null;
  domain: string;
  expiry_date?: string;
  handle?: string;
  nameservers: string[];
  rdap_coverage: boolean;
  rdap_last_updated?: string;
  rdap_route?: RdapRoute;
  registrant_country?: string;
  registrant_org?: string;
  registrant_redacted: boolean | null;
  registrant_region?: string;
  registrar?: string;
  registrar_abuse_email?: string;
  registrar_abuse_phone?: string;
  registrar_detail?: {
    status: 'found' | 'no_referral' | 'failed';
    source?: string;
    registrant_org?: string;
    registrant_country?: string;
    registrant_region?: string;
    registrant_redacted?: boolean | null;
    source_error?: string;
  };
  registrar_iana_id?: string;
  status: string[];
  tld_missing?: true;
  transfer_date?: string;
  updated_date?: string;
}

/** Registry validation applies to a POC at ARIN, or one specific address at APNIC. */
export interface RirContact {
  email_statuses?: Array<{ email: string; status: 'validated' | 'invalid'; note: string }>;
  emails: string[];
  handle?: string;
  kind?: string;
  name?: string;
  note?: string;
  phones: string[];
  roles: string[];
  status?: 'validated' | 'unvalidated' | 'invalid';
}

/** Optional evidence supplied with an IP or autonomous system registration. */
export interface RirEvidence {
  abuse_email?: string;
  abuse_email_status?: RirContact['status'];
  abuse_note?: string;
  contacts?: RirContact[];
  contacts_hint?: string;
  description?: string;
  org_address?: string;
  org_name?: string;
}

/** Normalized IP network record */
export interface NormalizedIpNetwork extends RirEvidence {
  cidr?: string;
  cidrs: string[];
  country?: string;
  covers_query?: boolean | null;
  end_address?: string;
  handle?: string;
  ip: string;
  ip_version?: string;
  last_changed?: string;
  name?: string;
  /** Reverse DNS hostname, null when PTR lookup fails or returns nothing. */
  ptr: string | null;
  ptr_source_error?: string;
  ptr_status: 'found' | 'not_found' | 'failed';
  rdap_source?: string;
  registration_date?: string;
  start_address?: string;
  type?: string;
  uncovered_ranges?: Array<{ start_address: string; end_address: string }>;
}

/** Normalized ASN record */
export interface NormalizedAsn extends RirEvidence {
  asn: string;
  country?: string;
  end_autnum?: number;
  handle?: string;
  last_changed?: string;
  name?: string;
  registration_date?: string;
  rir?: string;
  start_autnum?: number;
  type?: string;
}
