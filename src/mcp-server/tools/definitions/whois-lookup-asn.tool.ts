/**
 * @fileoverview whois_lookup_asn tool — ASN to org/RIR resolution via RIR RDAP.
 * @module mcp-server/tools/definitions/whois-lookup-asn.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { getRdapService } from '@/services/rdap/rdap-service.js';
import { getRoutingService } from '@/services/routing/routing-service.js';
import { ASN_PATTERN } from './_fqdn.js';
import { literal } from './_literal.js';
import { formatRir, includeContacts, rirFields } from './_rir.js';

export const whoisLookupAsn = tool('whois_lookup_asn', {
  title: 'ASN Lookup',
  description:
    'Resolve an Autonomous System Number (ASN) to its organization, country, abuse contact, registration and change dates, and RIR source via RDAP. Supply the ASN itself as a decimal from 1 to 4294967295 (e.g., "AS15169" or "15169"). For an IP address use whois_lookup_ip. Reserved numbers return reserved_asn. Opt into contacts or paged RIPEstat announcements separately from registry ownership.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },

  input: z.object({
    include_contacts: includeContacts,
    include_prefixes: z
      .boolean()
      .default(false)
      .describe(
        'Add an inventory of prefixes observed at the end of the default two-week RIS window, visible to at least ten full-feed peers.',
      ),
    prefix_limit: z
      .int()
      .positive()
      .default(100)
      .describe(
        'Prefixes per page when include_prefixes is true. Values over 10000 are reduced to 10000 with a notice.',
      ),
    prefix_offset: z
      .int()
      .nonnegative()
      .default(0)
      .describe('Zero-based prefix offset. Use announced.next_offset for the next page.'),
    asn: z
      .string()
      .min(1)
      .regex(
        ASN_PATTERN,
        'Provide decimal ASN digits with optional AS prefix, adjacent + and outer whitespace, such as AS15169.',
      )
      .describe(
        'Decimal ASN from 1 to 4294967295. Optional case-insensitive AS prefix and leading + ' +
          '(e.g., "AS15169", "AS 15169", "+15169"). Outer whitespace and whitespace after AS are accepted; ' +
          'whitespace inside digits or after + is invalid.',
      ),
  }),

  output: z.object({
    ...rirFields,
    announced: z
      .object({
        status: z
          .enum(['found', 'not_found', 'failed'])
          .describe(
            'Whether RIS observed qualifying announcements, none qualified, or the lookup failed.',
          ),
        total: z
          .int()
          .nullable()
          .describe('Distinct observed prefixes across all pages, or null on failure.'),
        prefixes: z
          .array(z.string())
          .describe('Page of observed CIDRs in numeric order, IPv4 before IPv6.'),
        next_offset: z.int().optional().describe('Next prefix_offset when more prefixes remain.'),
        observed_at: z
          .string()
          .optional()
          .describe('End of the RIPEstat observation window in UTC.'),
        source: z.string().describe('RIPEstat announced-prefixes endpoint.'),
        source_error: z.string().optional().describe('Failure of the optional routing lookup.'),
        notice: z.string().optional().describe('Adjustment to the requested page size.'),
      })
      .optional()
      .describe('Opt-in RIS observations, separate from registry ownership.'),
    asn: z.string().describe('Normalized ASN identifier (AS-prefixed, e.g., "AS15169").'),
    handle: z.string().optional().describe('RIR handle / object identifier.'),
    start_autnum: z.number().optional().describe('Start ASN of the registered range.'),
    end_autnum: z.number().optional().describe('End ASN of the registered range.'),
    name: z.string().optional().describe('ASN network name.'),
    type: z.string().optional().describe('ASN type (e.g., "DIRECT ALLOCATION").'),
    country: z
      .string()
      .optional()
      .describe('Country code from RDAP, with two-letter codes normalized to uppercase.'),
    org_name: z
      .string()
      .optional()
      .describe(
        'Registrant organization. For RIPE, only a direct organization registrant qualifies.',
      ),
    registration_date: z
      .string()
      .optional()
      .describe('RDAP registration event timestamp for this ASN, with its provider offset.'),
    last_changed: z
      .string()
      .optional()
      .describe('RDAP last changed event timestamp for this ASN, with its provider offset.'),
    rir: z
      .string()
      .optional()
      .describe(
        'Regional Internet Registry that manages this ASN (ARIN, RIPE, APNIC, LACNIC, AFRINIC).',
      ),
  }),

  errors: [
    {
      reason: 'registry_rate_limited',
      code: JsonRpcErrorCode.RateLimited,
      when: 'The registry refused the request because its query limit was exceeded.',
      recovery: 'Wait before querying this registry again.',
      thrownBy: 'service',
    },
    {
      reason: 'reserved_asn',
      code: JsonRpcErrorCode.ValidationError,
      when: 'IANA reserves this number for private use, documentation, AS_TRANS or the last ASN of its range.',
      recovery: 'Use a publicly assigned ASN to look up an operator.',
      retryable: false,
      thrownBy: 'service',
    },
    {
      reason: 'invalid_asn',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The complete token is not a decimal ASN from 1 to 4294967295.',
      recovery:
        'Provide a decimal integer from 1 to 4294967295, optionally prefixed with AS and +, such as "AS15169" or "+15169".',
      thrownBy: 'service',
    },
    {
      reason: 'asn_not_found',
      code: JsonRpcErrorCode.NotFound,
      when: 'The public ASN has no IANA bootstrap route or RDAP returned 404.',
      recovery:
        'The ASN is not found in any RIR RDAP database. Verify the ASN number is correct and assigned.',
      thrownBy: 'service',
    },
  ],

  enrichment: {
    totalCount: z
      .number()
      .optional()
      .describe('Total observed prefixes across pages when a continuation is available.'),
  },

  async handler(input, ctx) {
    ctx.log.info('RDAP ASN lookup', { asn: input.asn });

    const record = await getRdapService().lookupAsn(input.asn, ctx, input.include_contacts);
    if (!input.include_prefixes) return record;
    const announced = await getRoutingService().announced.page(
      record.asn,
      input.prefix_offset,
      input.prefix_limit,
      ctx,
    );
    ctx.signal.throwIfAborted();
    if (announced.total !== null && announced.next_offset !== undefined)
      ctx.enrich.total(announced.total);
    return { ...record, announced };
  },

  format: (result) => {
    const lines: string[] = [];
    lines.push(`# ASN: ${result.asn}`);
    if (result.org_name) lines.push(`**Organization:** ${literal(result.org_name)}`);
    if (result.rir) lines.push(`**RIR:** ${literal(result.rir)}`);
    if (result.name) lines.push(`**Network Name:** ${literal(result.name)}`);
    if (result.type) lines.push(`**Type:** ${literal(result.type)}`);
    if (result.country) lines.push(`**Country:** ${literal(result.country)}`);
    if (result.handle) lines.push(`**Handle:** ${literal(result.handle)}`);
    lines.push(...formatRir(result));
    if (result.registration_date)
      lines.push(`**Registration Date:** ${literal(result.registration_date)}`);
    if (result.last_changed) lines.push(`**Last Changed:** ${literal(result.last_changed)}`);
    if (result.start_autnum !== undefined && result.end_autnum !== undefined) {
      if (result.start_autnum === result.end_autnum) {
        lines.push(`**ASN Range:** ${result.start_autnum}`);
      } else {
        lines.push(`**ASN Range:** ${result.start_autnum} — ${result.end_autnum}`);
      }
    }

    if (result.announced) {
      const page = result.announced;
      lines.push(
        '\n## RIS announcements (separate from registry ownership)',
        `**Status:** ${page.status}`,
        `**Source:** ${page.source}`,
        `**Total:** ${page.total ?? 'Unknown'}`,
      );
      if (page.observed_at) lines.push(`**Observed at:** ${page.observed_at} UTC`);
      lines.push(
        `**Prefixes:** ${page.prefixes.join(', ') || (page.status === 'failed' ? 'Unavailable' : 'None on this page')}`,
      );
      if (page.next_offset !== undefined) lines.push(`**Next prefix_offset:** ${page.next_offset}`);
      if (page.notice) lines.push(page.notice);
      if (page.source_error) lines.push(`**Routing error:** ${literal(page.source_error)}`);
    }
    return [{ type: 'text', text: lines.join('\n') }];
  },
});
