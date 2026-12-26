/**
 * @fileoverview whois_get_dns tool — multi-type DNS record lookup via DNS-over-HTTPS.
 * @module mcp-server/tools/definitions/whois-get-dns.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { getDohService } from '@/services/doh/doh-service.js';
import { DNS_TYPE_NUMBERS, type DnsRecordType } from '@/services/doh/types.js';
import { dnsNameInput, requireDomainName, unicodeDomainOutput } from './_fqdn.js';
import { fencedLiteral, literal } from './_literal.js';
import { formatQuerySources, querySourcesSchema } from './_query-sources.js';

const DNS_RECORD_TYPES = Object.keys(DNS_TYPE_NUMBERS) as DnsRecordType[];
const LITERAL_DATA_TYPES = new Set<DnsRecordType>(['SRV', 'DS', 'DNSKEY', 'TLSA', 'HTTPS']);

export const whoisGetDns = tool('whois_get_dns', {
  title: 'DNS Record Lookup',
  description: `Fetch DNS records via DNS-over-HTTPS. Supports ${DNS_RECORD_TYPES.join(', ')}. Types resolve in parallel. NXDOMAIN means an absent terminal name and retains preceding aliases. NOERROR without answers is empty data. Each query reports the resolver AD flag and any prior extended DNS errors. DNS failures and truncation are errors if no resolver succeeds. TXT, SRV, DS, DNSKEY, TLSA, and HTTPS data retain their literal presentation.`,
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },

  input: z.object({
    domain: dnsNameInput,
    types: z
      .array(z.enum(DNS_RECORD_TYPES).describe('A DNS record type to fetch.'))
      .min(1)
      .default(['A', 'AAAA', 'MX', 'TXT', 'NS'])
      .describe(
        'Nonempty list of DNS record types to fetch; duplicates are queried once. Defaults to [A, AAAA, MX, TXT, NS]. ' +
          'Specify more types to expand coverage (e.g., add CAA to check certificate authority authorization).',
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
        'Aggregate resolver indicator: cloudflare when any query consumed a successful Cloudflare response; ' +
          'otherwise nextdns. See query_sources for each requested type.',
      ),
    query_sources: querySourcesSchema,
  }),

  errors: [
    {
      reason: 'dns_response_failed',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'A requested type failed with a DNS failure status, truncation or malformed response. Validation failures take priority in request order. Malformed responses and DNSSEC validation failures are not retryable.',
      recovery: 'Retry the DNS query later or choose another record type.',
      thrownBy: 'service',
      retryable: true,
    },
  ],

  async handler(input, ctx) {
    const normalized = requireDomainName(input.domain, 'dns');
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
      `**Source (aggregate):** ${result.source} — ${result.source === 'cloudflare' ? 'at least one query used Cloudflare' : 'all queries used NextDNS'}`,
    );
    lines.push(formatQuerySources(result.query_sources));
    lines.push(
      `**NXDOMAIN:** ${result.nxdomain === true ? 'Yes — at least one query returned NXDOMAIN' : 'No'}`,
    );

    const byType = Map.groupBy(result.records, (rec) => rec.type);
    for (const [type, recs] of byType) {
      lines.push(`\n## ${type}`);
      for (const rec of recs) {
        // Backticks distinguish TXT data visually; they are not a security boundary.
        if (type === 'TXT') {
          lines.push(`- name: ${rec.name} | TTL: ${rec.ttl}s`, fencedLiteral(rec.data));
        } else if (LITERAL_DATA_TYPES.has(type)) {
          lines.push(`- name: ${rec.name} | TTL: ${rec.ttl}s | data: ${literal(rec.data)}`);
        } else lines.push(`- **${rec.data}** | name: ${rec.name} | TTL: ${rec.ttl}s`);
      }
    }

    if (result.records.length === 0 && result.nxdomain !== true) {
      lines.push('\nNo records found for the requested types.');
    }

    return [{ type: 'text', text: lines.join('\n') }];
  },
});
