/**
 * @fileoverview whois_get_dns tool — multi-type DNS record lookup via DNS-over-HTTPS.
 * @module mcp-server/tools/definitions/whois-get-dns.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { getDohService } from '@/services/doh/doh-service.js';
import { DNS_TYPE_NUMBERS, type DnsRecordType } from '@/services/doh/types.js';
import { dnsNameInput, requireDomainName, unicodeDomainOutput } from './_fqdn.js';
import { formatTxt, literal } from './_literal.js';
import {
  failedQueriesSchema,
  formatFailedQueries,
  formatQuerySources,
  querySourcesSchema,
} from './_query-sources.js';

const DNS_RECORD_TYPES = Object.keys(DNS_TYPE_NUMBERS) as DnsRecordType[];
const LITERAL_DATA_TYPES = new Set<DnsRecordType>(['SRV', 'DS', 'DNSKEY', 'TLSA', 'HTTPS']);

export const whoisGetDns = tool('whois_get_dns', {
  title: 'DNS Record Lookup',
  description: `Fetch DNS records via DNS-over-HTTPS. Supports ${DNS_RECORD_TYPES.join(', ')}. Types resolve in parallel. NXDOMAIN retains aliases before an absent terminal name. NOERROR without answers is empty data. Each answered type reports resolver AD and prior extended DNS errors. Check failed_queries for unresolved types, including truncated replies when no resolver succeeds. If every type fails the tool returns an error. TXT, SRV, DS, DNSKEY, TLSA and HTTPS data retain literal presentation.`,
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },

  input: z.object({
    domain: dnsNameInput,
    types: z
      .array(z.enum(DNS_RECORD_TYPES).describe('A DNS record type to fetch.'))
      .min(1)
      .default(['A', 'AAAA', 'MX', 'TXT', 'NS'])
      .describe(
        'Nonempty list of DNS record types to fetch; duplicates are queried once. Defaults to [A, AAAA, MX, TXT, NS]. ' +
          'IPv4 addresses require PTR as the only distinct type.',
      ),
  }),

  output: z.object({
    domain: z.string().describe('ASCII DNS owner queried.'),
    unicode_domain: unicodeDomainOutput,
    nxdomain: z
      .boolean()
      .describe(
        'True when at least one requested type returned NXDOMAIN / Status 3. ' +
          'Supported answers, including aliases preceding the absent terminal name, remain in records. This is data, not an error.',
      ),
    records: z
      .array(
        z
          .object({
            type: z.enum(DNS_RECORD_TYPES).describe('DNS record type.'),
            name: z.string().describe('Record owner name.'),
            ttl: z.number().describe('Time-to-live in seconds.'),
            data: z.string().describe('Record data in the resolver’s original presentation.'),
          })
          .describe('A single DNS resource record.'),
      )
      .describe(
        'Matching CNAMEs across queries retain the first requested presentation and minimum TTL. Duplicates within a single reply remain distinct.',
      ),
    source: z
      .enum(['cloudflare', 'nextdns'])
      .describe(
        'Cloudflare if it answered any query, otherwise NextDNS. See query_sources for each answered type.',
      ),
    query_sources: querySourcesSchema,
    failed_queries: failedQueriesSchema,
  }),

  errors: [
    {
      reason: 'dns_response_failed',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'All requested types failed and the selected diagnosis is a DNS failure status, truncation, malformed response or timeout. Timeouts retain their timeout code. DNSSEC validation failures take priority in request order. Malformed responses and validation failures are not retryable.',
      recovery: 'Retry the DNS query later or choose another record type.',
      thrownBy: 'service',
      retryable: true,
    },
  ],

  async handler(input, ctx) {
    const normalized = requireDomainName(input.domain, 'dns', input.types);
    ctx.log.info('DNS lookup via DoH', { domain: normalized.domain, types: input.types });
    return {
      ...(await getDohService().lookup(normalized.domain, input.types, ctx)),
      ...normalized,
    };
  },

  format: (result) => {
    const lines: string[] = [];
    lines.push(`# DNS Records: ${result.domain}`);
    if (result.unicode_domain) lines.push(`**Unicode Display:** ${literal(result.unicode_domain)}`);
    lines.push(
      `**Source (aggregate):** ${result.source} — ${result.source === 'cloudflare' ? 'Cloudflare answered at least one query' : 'only NextDNS answered'}`,
    );
    lines.push(formatQuerySources(result.query_sources));
    if (result.failed_queries) lines.push(...formatFailedQueries(result.failed_queries));
    lines.push(
      `**NXDOMAIN:** ${result.nxdomain === true ? 'Yes — at least one query returned NXDOMAIN' : 'No'}`,
    );

    const byType = Map.groupBy(result.records, (rec) => rec.type);
    for (const [type, recs] of byType) {
      lines.push(`\n## ${type}`);
      if (type === 'TXT') {
        lines.push(...formatTxt(recs));
        continue;
      }
      for (const rec of recs) {
        if (LITERAL_DATA_TYPES.has(type)) {
          lines.push(`- name: ${rec.name} | TTL: ${rec.ttl}s | data: ${literal(rec.data)}`);
        } else lines.push(`- **${rec.data}** | name: ${rec.name} | TTL: ${rec.ttl}s`);
      }
    }

    if (result.records.length === 0 && result.nxdomain !== true && !result.failed_queries) {
      lines.push('\nNo records found for the requested types.');
    }

    return [{ type: 'text', text: lines.join('\n') }];
  },
});
