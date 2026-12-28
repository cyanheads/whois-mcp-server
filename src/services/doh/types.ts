/**
 * @fileoverview DNS-over-HTTPS service types — raw upstream and normalized shapes.
 * @module services/doh/types
 */

import { z } from '@cyanheads/mcp-ts-core';

/** DNS type numeric codes */
export const DNS_TYPE_NUMBERS = {
  A: 1,
  AAAA: 28,
  MX: 15,
  TXT: 16,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  CAA: 257,
  PTR: 12,
  SRV: 33,
  DS: 43,
  DNSKEY: 48,
  TLSA: 52,
  HTTPS: 65,
} as const;

/** DNS record types supported by the server */
export type DnsRecordType = keyof typeof DNS_TYPE_NUMBERS;

/** A diagnostic from a failed resolver, distinct from the answering source. */
export interface ExtendedDnsError {
  code: number;
  resolver: DnsResolver;
  text: string;
}

/** Resolvers available for DNS queries. */
export type DnsResolver = 'cloudflare' | 'nextdns';

/** AD is an assertion by the resolver, independent of registry signing. */
export interface DnsQuerySource {
  dnssec_validated: boolean | null;
  extended_errors?: ExtendedDnsError[];
  source: DnsResolver;
  type: DnsRecordType;
}

/** Validate the envelope first. A failed or truncated response can carry partial records. */
export const dohResponseSchema = z.object({
  AD: z.unknown().optional(),
  Comment: z.unknown().optional(),
  Status: z.uint32().max(4095),
  TC: z.boolean().nullish(),
  Answer: z.unknown().optional(),
});

/** Validated DoH reply before normalization. */
export type DohResponse = z.infer<typeof dohResponseSchema>;

/** A single normalized DNS record */
export interface NormalizedDnsRecord {
  data: string;
  name: string;
  ttl: number;
  type: DnsRecordType;
}

/** No resolver is attributed when a derived owner cannot be queried. */
export interface FailedDnsQuery {
  extended_errors?: ExtendedDnsError[];
  message: string;
  name: string;
  resolver: DnsResolver | null;
  retryable: boolean;
  status?: number;
  truncated?: boolean;
  type: DnsRecordType;
}

/** Result of a multi-type DNS lookup */
export interface DnsLookupResult {
  domain: string;
  failed_queries?: FailedDnsQuery[];
  nxdomain: boolean;
  query_sources: DnsQuerySource[];
  records: NormalizedDnsRecord[];
  source: DnsResolver;
}

/** Best-effort reverse lookup distinguishes a hostname, successful absence and failure. */
export type PtrLookupResult = { ptr_extended_errors?: ExtendedDnsError[] } & (
  | { ptr: string; ptr_status: 'found' }
  | { ptr: null; ptr_status: 'not_found' }
  | { ptr: null; ptr_status: 'failed'; ptr_source_error: string }
);
