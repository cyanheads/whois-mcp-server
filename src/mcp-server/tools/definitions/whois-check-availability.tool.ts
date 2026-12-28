/**
 * @fileoverview whois_check_availability tool — registry record status without an eligibility guarantee.
 * @module mcp-server/tools/definitions/whois-check-availability.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { getRdapService } from '@/services/rdap/rdap-service.js';
import { registrationNameInput, requireDomainName, unicodeDomainOutput } from './_fqdn.js';
import { literal } from './_literal.js';

export const whoisCheckAvailability = tool('whois_check_availability', {
  title: 'Domain Registration Status',
  description:
    'Check RDAP record presence. A found record stays registered (available false), even in redemption period, when restoration is possible. Pending delete alone indicates impending removal, but check for accompanying redemption period or pending restore. A missing record (not_found) or missing coverage (unknown) leaves availability null. No drop date or registration eligibility is guaranteed. Known ICANN subdomains are rejected with their registrable parent. Private suffixes are not registration boundaries. Use whois_lookup_domain for the full record.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },

  input: z.object({
    domain: registrationNameInput,
  }),

  output: z.object({
    domain: z.string().describe('Lowercase ASCII domain checked.'),
    unicode_domain: unicodeDomainOutput,
    rdap_route: z
      .enum(['iana', 'registry'])
      .optional()
      .describe('Route from the IANA bootstrap or the registry directory.'),
    coverage_note: z
      .string()
      .optional()
      .describe('IANA root or operator evidence when no RDAP route is known.'),
    status: z
      .array(z.string())
      .optional()
      .describe('Registry status codes in provider order when published for a found record.'),
    registration_status: z
      .enum(['registered', 'not_found', 'unknown'])
      .describe(
        'Registry record present, absent, or RDAP coverage unavailable; never registration eligibility.',
      ),
    available: z
      .literal(false)
      .nullable()
      .describe(
        'False when a registration record exists; otherwise null. A registry miss never establishes availability.',
      ),
    rdap_coverage: z.boolean().describe('True when a RDAP server was found for this TLD.'),
    registrar: z.string().optional().describe('Registrar name when available: false.'),
    expiry_date: z.string().optional().describe('Expiry date when available: false.'),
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
      reason: 'rdap_invalid_domain_response',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'The primary RDAP response is not a matching successful domain object.',
      recovery: 'Retry later when the registry returns a valid matching domain record.',
      retryable: false,
      thrownBy: 'service',
    },
    {
      reason: 'non_registrable_domain',
      code: JsonRpcErrorCode.ValidationError,
      when: 'An ICANN-recognized suffix identifies the query as a subdomain.',
      recovery:
        'Query the registrable parent named in the error instead; no eligibility is implied.',
      thrownBy: 'service',
    },
  ],

  async handler(input, ctx) {
    const normalized = requireDomainName(input.domain, 'registration');
    const domain = normalized.domain.toLowerCase();
    ctx.log.info('RDAP availability check', { domain });

    const result = await getRdapService().checkAvailability(normalized.domain, ctx);

    const registered = result.registration_status === 'registered';
    return {
      ...normalized,
      domain,
      available: result.available,
      registration_status: result.registration_status,
      rdap_coverage: registered ? true : result.rdap_coverage,
      ...(registered
        ? {
            registrar: result.record.registrar,
            expiry_date: result.record.expiry_date,
            rdap_route: result.record.rdap_route,
            ...(result.record.status.length && { status: result.record.status }),
          }
        : result.registration_status === 'not_found'
          ? { rdap_route: result.rdap_route }
          : result.coverage_note && { coverage_note: result.coverage_note }),
    };
  },

  format: (result) => {
    const lines: string[] = [];
    lines.push(`# Domain: ${result.domain}`);
    if (result.unicode_domain) lines.push(`**Unicode Display:** ${literal(result.unicode_domain)}`);

    lines.push(`**Registration Status:** ${result.registration_status}`);
    lines.push(
      `**Available:** ${result.available === false ? 'No — registered' : 'Unknown — RDAP record absence does not establish eligibility'}`,
    );
    lines.push(`**RDAP Coverage:** ${result.rdap_coverage ? 'Yes' : 'No'}`);

    if (result.rdap_route) lines.push(`**RDAP Route:** ${result.rdap_route}`);
    if (result.coverage_note) lines.push(`**Coverage Note:** ${literal(result.coverage_note)}`);
    if (result.status) lines.push(`**Status:** ${result.status.map(literal).join(', ')}`);
    if (result.registrar) lines.push(`**Registrar:** ${literal(result.registrar)}`);
    if (result.expiry_date) lines.push(`**Expires:** ${literal(result.expiry_date)}`);

    return [{ type: 'text', text: lines.join('\n') }];
  },
});
