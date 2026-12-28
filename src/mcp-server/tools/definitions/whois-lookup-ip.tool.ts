/**
 * @fileoverview whois_lookup_ip tool — IP address / CIDR lookup via RIR RDAP with PTR reverse DNS.
 * @module mcp-server/tools/definitions/whois-lookup-ip.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { getDohService } from '@/services/doh/doh-service.js';
import { getRdapService, ipv4ToPtr, ipv6ToPtr, validateIp } from '@/services/rdap/rdap-service.js';
import { getRoutingService } from '@/services/routing/routing-service.js';
import { IP_PATTERN } from './_fqdn.js';
import { literal } from './_literal.js';
import { extendedErrorsSchema, formatExtendedErrors } from './_query-sources.js';
import { formatRir, includeContacts, rirFields } from './_rir.js';

export const whoisLookupIp = tool('whois_lookup_ip', {
  title: 'IP Address / Network Lookup',
  description:
    'Look up an IP address or CIDR block via RIR RDAP (ARIN, RIPE, APNIC, LACNIC, AFRINIC — auto-routed ' +
    'via IANA bootstrap). Returns netblock, org, country, all provider CIDRs, abuse contact email, object registration and change dates, and reverse DNS (PTR) ' +
    'via DoH. PTR status distinguishes found, not_found, and failed with ptr_source_error. Alias traversal is limited ' +
    'to five transitions under one DNS deadline. CIDR input queries the supplied address. Check covers_query before attributing the entire block to the returned registration. ' +
    'The server excludes IPv4 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 255/8 ' +
    'and IPv6 ::1/128, fc00::/7, fe80::/10. Other special-use addresses remain eligible for lookup. ' +
    'include_routing optionally adds RIPEstat RIS-observed prefix and all origin ASNs for whois_lookup_asn; ' +
    'routing observations use eight-hour dumps and are separate from registry ownership. Optional failure retains RDAP/PTR.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },

  input: z.object({
    include_contacts: includeContacts,
    include_routing: z
      .boolean()
      .default(false)
      .describe(
        'Add separately attributed RIS routing observations under one 3000 ms deadline. Omitted/false makes no routing request; no ASN-detail lookups are performed.',
      ),
    ip: z
      .string()
      .min(1)
      .regex(
        IP_PATTERN,
        'Provide an IPv4/IPv6 address with at most one decimal CIDR prefix; no spaces, brackets or zone IDs.',
      )
      .describe(
        'IPv4 address (e.g., "8.8.8.8"), IPv6 address (e.g., "2001:4860:4860::8888"), or CIDR notation ' +
          '(e.g., "192.0.2.0/24"). One decimal prefix in 0–32 (IPv4) or 0–128 (IPv6); no whitespace, ' +
          'zone IDs, or brackets. IPv4-mapped IPv6 uses its embedded IPv4 for lookup and PTR.',
      ),
  }),

  output: z.object({
    ...rirFields,
    routing: z
      .object({
        status: z
          .enum(['found', 'not_found', 'failed'])
          .describe('RIS observation found, successful absence, or optional upstream failure.'),
        prefix: z
          .string()
          .nullable()
          .describe(
            'RIS-observed containing prefix, independent of registry allocation CIDRs; null on absence/failure.',
          ),
        origin_asns: z
          .array(z.string())
          .describe(
            'All observed origin ASNs in provider order, directly accepted by whois_lookup_asn.',
          ),
        source: z.string().describe('RIPEstat Network Info data source URL.'),
        snapshot_basis: z.string().describe('RIS eight-hour dump basis and ownership distinction.'),
        next_tool: z
          .literal('whois_lookup_asn')
          .describe('Use this tool with an origin_asns value to retrieve ASN details.'),
        source_error: z
          .string()
          .optional()
          .describe('Optional routing failure explanation; RDAP and PTR remain usable.'),
        recovery: z.string().optional().describe('How to retry optional routing after a failure.'),
      })
      .optional()
      .describe(
        'Routing detail only when include_routing is enabled; separate from registry ownership.',
      ),
    ip: z.string().describe('The IP or CIDR queried.'),
    handle: z.string().optional().describe('RIR handle / object identifier.'),
    start_address: z.string().optional().describe('Start address of the IP netblock.'),
    end_address: z.string().optional().describe('End address of the IP netblock.'),
    covers_query: z
      .boolean()
      .nullable()
      .optional()
      .describe(
        'Whether this registration contains the entire requested CIDR. Null for missing or incomparable bounds. Omitted for a bare address.',
      ),
    uncovered_ranges: z
      .array(
        z
          .object({
            start_address: z
              .string()
              .describe('First address outside this registration, inclusive.'),
            end_address: z.string().describe('Last address of this uncovered interval, inclusive.'),
          })
          .describe('An inclusive interval outside the returned registration.'),
      )
      .optional()
      .describe(
        'When covers_query is false, every part of the queried CIDR outside the returned range, in ascending order and in the query address family.',
      ),
    cidr: z
      .string()
      .optional()
      .describe('Provider CIDR only when the allocation has exactly one component.'),
    cidrs: z
      .array(z.string())
      .describe('All provider CIDR components in upstream order; empty when absent.'),
    ip_version: z.string().optional().describe('IP version: "v4" or "v6".'),
    name: z.string().optional().describe('Network name assigned by the RIR.'),
    type: z.string().optional().describe('Network type (e.g., "DIRECT ALLOCATION").'),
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
      .describe('RDAP registration event timestamp for this network, with its provider offset.'),
    last_changed: z
      .string()
      .optional()
      .describe('RDAP last changed event timestamp for this network, with its provider offset.'),
    ptr: z
      .string()
      .nullable()
      .describe(
        'Reverse DNS hostname (PTR record). Null when PTR lookup fails, returns no answer, or domain is NXDOMAIN.',
      ),
    ptr_status: z
      .enum(['found', 'not_found', 'failed'])
      .describe(
        'PTR outcome: matching hostname, successful absence, or failed resolver/alias traversal.',
      ),
    ptr_source_error: z
      .string()
      .optional()
      .describe('PTR failure explanation; RDAP data remains usable.'),
    ptr_extended_errors: extendedErrorsSchema
      .optional()
      .describe(
        'Resolver diagnostics from recovered queries along the reverse DNS lookup, in traversal order.',
      ),
    rdap_source: z
      .string()
      .optional()
      .describe('RIR that provided the RDAP data (ARIN, RIPE, APNIC, LACNIC, AFRINIC).'),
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
      reason: 'ip_no_rdap_route',
      code: JsonRpcErrorCode.NotFound,
      when: 'A successfully loaded IANA bootstrap has no covering RIR route.',
      recovery: 'Try another address; this range has no RDAP route in the IANA bootstrap.',
      retryable: false,
      thrownBy: 'service',
    },
    {
      reason: 'invalid_ip',
      code: JsonRpcErrorCode.ValidationError,
      when: 'Input is not a valid IPv4, IPv6, or CIDR address.',
      recovery:
        'Provide a valid IPv4 (e.g., "8.8.8.8"), IPv6 (e.g., "2001:db8::1"), or CIDR (e.g., "192.0.2.0/24").',
    },
    {
      reason: 'private_range',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The numeric address falls within the server’s explicit excluded ranges.',
      recovery: 'Choose an address outside the excluded ranges listed in this tool’s description.',
      thrownBy: 'service',
    },
    {
      reason: 'ip_not_found',
      code: JsonRpcErrorCode.NotFound,
      when: 'RIR RDAP returned 404 — no netblock record for this address.',
      recovery:
        'The IP address is not found in any RIR RDAP database. Try a different IP or verify it is globally routable.',
      thrownBy: 'service',
    },
  ],

  async handler(input, ctx) {
    const parsed = validateIp(input.ip);
    if (!parsed.valid) {
      throw ctx.fail('invalid_ip', `"${input.ip}" is not a valid IPv4, IPv6, or CIDR address.`);
    }

    ctx.log.info('RDAP IP lookup', { ip: input.ip });

    // getRdapService().lookupIp already throws invalid_ip / private_range via factories with data.reason
    const network = await getRdapService().lookupIp(input.ip, ctx, input.include_contacts);

    // PTR lookup — best-effort, failure = null
    const { base, isIpv6 } = parsed;
    const ptrName = isIpv6 ? ipv6ToPtr(base) : ipv4ToPtr(base);
    const [ptr, routing] = await Promise.all([
      getDohService().ptrLookup(ptrName, ctx),
      input.include_routing ? getRoutingService().lookup(base, ctx) : undefined,
    ]);
    ctx.signal.throwIfAborted();
    return { ...network, ...ptr, ...(routing ? { routing } : {}) };
  },

  format: (result) => {
    const lines: string[] = [];
    lines.push(`# IP: ${result.ip}`);
    if (result.rdap_source) lines.push(`**RIR Source:** ${literal(result.rdap_source)}`);
    if (result.org_name) lines.push(`**Organization:** ${literal(result.org_name)}`);
    if (result.cidr !== undefined && !result.cidrs.includes(result.cidr))
      lines.push(`**CIDR:** ${literal(result.cidr)}`);
    if (result.cidrs.length) {
      const label = result.cidrs.length === 1 ? 'CIDR' : 'CIDRs';
      lines.push(`**${label}:** ${result.cidrs.map(literal).join(', ')}`);
    }
    if (result.start_address !== undefined && result.end_address !== undefined) {
      lines.push(`**Range:** ${literal(result.start_address)} — ${literal(result.end_address)}`);
    } else if (result.start_address !== undefined) {
      lines.push(`**Range Start:** ${literal(result.start_address)}`);
    } else if (result.end_address !== undefined) {
      lines.push(`**Range End:** ${literal(result.end_address)}`);
    }
    if (result.covers_query !== undefined)
      lines.push(
        `**Covers Query:** ${result.covers_query === null ? 'Unknown' : result.covers_query ? 'Yes' : 'No'}`,
      );
    for (const gap of result.uncovered_ranges ?? [])
      lines.push(`**Uncovered:** ${literal(gap.start_address)} — ${literal(gap.end_address)}`);
    if (result.name) lines.push(`**Network Name:** ${literal(result.name)}`);
    if (result.type) lines.push(`**Type:** ${literal(result.type)}`);
    if (result.ip_version) lines.push(`**IP Version:** ${literal(result.ip_version)}`);
    if (result.country) lines.push(`**Country:** ${literal(result.country)}`);
    if (result.handle) lines.push(`**Handle:** ${literal(result.handle)}`);
    lines.push(...formatRir(result));
    if (result.registration_date)
      lines.push(`**Registration Date:** ${literal(result.registration_date)}`);
    if (result.last_changed) lines.push(`**Last Changed:** ${literal(result.last_changed)}`);
    lines.push(`**Reverse DNS (PTR):** ${literal(result.ptr ?? 'Not available')}`);
    lines.push(`**PTR Status:** ${result.ptr_status}`);
    if (result.ptr_source_error) lines.push(`**PTR Error:** ${literal(result.ptr_source_error)}`);
    if (result.ptr_extended_errors) lines.push(formatExtendedErrors(result.ptr_extended_errors));
    if (result.routing) {
      const routing = result.routing;
      lines.push(
        '\n## Routing observations (separate from registry ownership)',
        `**Routing Status:** ${routing.status}`,
        `**Routing Source:** ${literal(routing.source)}`,
        `**Snapshot Basis:** ${literal(routing.snapshot_basis)}`,
        `**Observed Prefix:** ${literal(routing.prefix ?? 'Not available')}`,
        `**Origin ASNs:** ${routing.origin_asns.length ? routing.origin_asns.map(literal).join(', ') : 'None observed'}`,
        `**Next tool:** ${routing.next_tool} — pass an origin_asns value as asn; no ASN details were fetched.`,
      );
      if (routing.source_error) lines.push(`**Routing Error:** ${literal(routing.source_error)}`);
      if (routing.recovery) lines.push(`**Routing Recovery:** ${literal(routing.recovery)}`);
    }

    return [{ type: 'text', text: lines.join('\n') }];
  },
});
