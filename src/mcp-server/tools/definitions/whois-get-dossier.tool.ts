/**
 * @fileoverview whois_get_dossier tool — one-call domain triage combining RDAP + DNS in parallel.
 * @module mcp-server/tools/definitions/whois-get-dossier.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode, McpError } from '@cyanheads/mcp-ts-core/errors';
import { parse } from 'tldts';
import { lookupDmarc } from '@/services/doh/dmarc.js';
import { DnsLookupFailure, getDohService } from '@/services/doh/doh-service.js';
import type { NormalizedDnsRecord } from '@/services/doh/types.js';
import {
  getRdapService,
  icannRegistrableParent,
  isDomainNotFound,
} from '@/services/rdap/rdap-service.js';
import type { NormalizedDomain } from '@/services/rdap/types.js';
import { registrationNameInput, requireDomainName, unicodeDomainOutput } from './_fqdn.js';
import { fencedLiteral, formatTxt, literal } from './_literal.js';
import {
  failedQueriesSchema,
  formatFailedQueries,
  formatQuerySources,
  querySourcesSchema,
} from './_query-sources.js';

/** Infer NS provider from the first NS record data (e.g., ns1.cloudflare.com → cloudflare) */
function inferNsProvider(nsRecords: NormalizedDnsRecord[]): string | undefined {
  if (nsRecords.length === 0) return;
  const ns = (nsRecords[0]?.data ?? '').toLowerCase().replace(/\.$/, '');
  // Common providers
  if (hasDomain(ns, 'cloudflare.com')) return 'Cloudflare';
  if (/(^|\.)awsdns-\d+\.(com|net|org|co\.uk)$/.test(ns) || hasDomain(ns, 'amazonaws.com'))
    return 'AWS Route 53';
  if (hasDomain(ns, 'google.com', 'googledomains.com')) return 'Google Cloud DNS';
  if (
    hasDomain(
      ns,
      'azure-dns.com',
      'azure-dns.net',
      'azure-dns.org',
      'azure-dns.info',
      'microsoftdns.com',
    )
  )
    return 'Azure DNS';
  if (hasDomain(ns, 'namebrightdns.com', 'namebright.com')) return 'NameBright';
  if (hasDomain(ns, 'nsone.net', 'ns1.com')) return 'NS1';
  if (hasDomain(ns, 'dnsimple.com')) return 'DNSimple';
  if (hasDomain(ns, 'domaincontrol.com')) return 'GoDaddy';
  if (hasDomain(ns, 'name.com')) return 'Name.com';
  if (hasDomain(ns, 'registrar-servers.com')) return 'Namecheap';
  return providerLabel(ns);
}

/** Infer MX provider from the first MX record data */
function inferMxProvider(mxRecords: NormalizedDnsRecord[]): string | undefined {
  if (mxRecords.length === 0) return;
  const mx = (mxRecords[0]?.data ?? '')
    .trim()
    .replace(/^\d+\s+/, '')
    .toLowerCase()
    .replace(/\.$/, '');
  if (hasDomain(mx, 'google.com', 'googlemail.com')) return 'Google Workspace';
  if (hasDomain(mx, 'outlook.com', 'microsoft.com', 'office365.com')) return 'Microsoft 365';
  if (hasDomain(mx, 'mxroute.com')) return 'MXroute';
  if (hasDomain(mx, 'mailchannels.net')) return 'MailChannels';
  if (hasDomain(mx, 'amazonses.com', 'amazonaws.com')) return 'Amazon SES';
  if (hasDomain(mx, 'fastmail.com', 'messagingengine.com')) return 'Fastmail';
  if (hasDomain(mx, 'protonmail.com', 'protonmail.ch')) return 'ProtonMail';
  if (hasDomain(mx, 'zoho.com')) return 'Zoho Mail';
  if (hasDomain(mx, 'sendgrid.net')) return 'SendGrid';
  if (hasDomain(mx, 'mailgun.org')) return 'Mailgun';
  return providerLabel(mx);
}

/** Infer a label from the hostname when a known provider does not match. */
function providerLabel(hostname: string): string | undefined {
  const suffix = parse(hostname, { allowPrivateDomains: false });
  if (suffix.isIcann) return suffix.domainWithoutSuffix ?? undefined;
  return hostname.split('.').at(-2);
}

/** Match whole DNS domains, including their subdomains. */
function hasDomain(hostname: string, ...domains: string[]): boolean {
  return domains.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
}

/** Compute domain age in days from creation date string */
function ageDaysFromCreated(createdDate: string | undefined): number | undefined {
  if (!createdDate) return;
  const created = new Date(createdDate);
  if (Number.isNaN(created.getTime())) return;
  const diffMs = Date.now() - created.getTime();
  return Math.floor(diffMs / (1000 * 60 * 60 * 24));
}

export const whoisGetDossier = tool('whois_get_dossier', {
  title: 'Domain Dossier',
  description:
    'Fetch exact registration and query A, MX, NS and TXT in parallel for the supplied hostname. After an exact registry 404, check the ICANN registrable parent when known and identify it as registration_domain. Check aliases and record_owners before attributing answers or NS and mail provider hints. Check dns_failed_queries before interpreting empty arrays. DMARC checks the supplied name and, after absence, its registrable parent without determining effective policy. Includes registrar, domain age and privacy evidence. A failed source leaves partial results when the other succeeds. Use whois_lookup_domain for full registration details or whois_get_dns for additional types.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },

  input: z.object({
    domain: registrationNameInput,
  }),

  output: z.object({
    domain: z.string().describe('Lowercase ASCII domain used for DNS.'),
    unicode_domain: unicodeDomainOutput,
    registration_domain: z
      .string()
      .optional()
      .describe(
        'ICANN registrable parent queried for registration after an exact 404. Omitted when registration was queried only for domain.',
      ),

    // Registration section
    rdap_route: z
      .enum(['iana', 'registry'])
      .optional()
      .describe('Route from the IANA bootstrap or the registry directory.'),
    coverage_note: z
      .string()
      .optional()
      .describe('IANA root or operator evidence when no RDAP route is known.'),
    transfer_date: z
      .string()
      .optional()
      .describe(
        'Latest registry transfer timestamp for the registration subject. Absence proves nothing about prior transfers.',
      ),
    rdap_coverage: z
      .boolean()
      .nullable()
      .describe(
        'True when a registry route exists, false without coverage or null on failure with rdap_source_error.',
      ),
    registered: z
      .boolean()
      .nullable()
      .describe(
        'True when a registration record was found for registration_domain or, when omitted, domain. False means the registration query returned 404. Null means coverage was absent or the query failed.',
      ),
    registrar: z.string().optional().describe('Registrar name from registration record.'),
    registrar_abuse_email: z
      .string()
      .optional()
      .describe('Registrar abuse email published by the registry for the registration subject.'),
    registrar_abuse_phone: z
      .string()
      .optional()
      .describe(
        'Registrar abuse telephone published by the registry for the registration subject.',
      ),
    created_date: z.string().optional().describe('ISO 8601 registration creation date.'),
    expiry_date: z.string().optional().describe('ISO 8601 registration expiry date.'),
    age_days: z
      .number()
      .nullable()
      .describe('Domain age in days since created_date. Null without a usable date.'),
    dnssec_signed: z
      .boolean()
      .nullable()
      .describe('Provider delegationSigned value; null when evidence or RDAP coverage is absent.'),
    privacy_redacted: z
      .boolean()
      .nullable()
      .describe(
        'True for explicit registrant redaction evidence; null when evidence or RDAP coverage is absent.',
      ),
    status: z.array(z.string()).describe('EPP status codes. Empty when RDAP leg failed.'),
    nameservers: z
      .array(z.string())
      .describe('Authoritative nameservers. Empty when RDAP leg failed.'),

    // DNS section
    query_sources: querySourcesSchema
      .optional()
      .describe(
        'One entry per answered A, MX, NS or TXT query for the supplied hostname, in request order. Excludes DMARC.',
      ),
    dns_failed_queries: failedQueriesSchema,
    dmarc_domain: z
      .string()
      .optional()
      .describe(
        'Exact or ICANN parent domain queried for matching _dmarc TXT, including answers via aliases.',
      ),
    dmarc_records: z
      .array(z.string())
      .optional()
      .describe('Raw DMARC TXT matches in order. Empty on successful absence, omitted on failure.'),
    aliases: z
      .array(
        z
          .object({
            name: z.string().describe('CNAME owner returned by the resolver.'),
            target: z.string().describe('Target of this CNAME hop.'),
          })
          .describe('An observed DNS alias.'),
      )
      .optional()
      .describe(
        'CNAME hops from answered A, MX, NS and TXT queries, including those preceding NXDOMAIN. Omitted when all four fail.',
      ),
    record_owners: z
      .object({
        A: z.array(z.string()).describe('Owners of a_records in the same order.'),
        MX: z.array(z.string()).describe('Owners of mx_records in the same order.'),
        NS: z.array(z.string()).describe('Owners of ns_records in the same order.'),
        TXT: z.array(z.string()).describe('Owners of txt_records in the same order.'),
      })
      .optional()
      .describe(
        'Match each base answer to its owner by index within the record type. Omitted when all four base queries fail.',
      ),
    a_records: z
      .array(z.string())
      .describe('IPv4 addresses (A records). Empty when DNS failed or no A answers were returned.'),
    mx_records: z
      .array(z.string())
      .describe(
        'Mail exchanges. A null MX (0 .) means its owner accepts no mail. Empty when no MX evidence is returned.',
      ),
    ns_records: z
      .array(z.string())
      .describe(
        'DNS nameservers from live DNS (NS data). Empty when DNS failed or no NS answers were returned.',
      ),
    txt_records: z
      .array(z.string())
      .describe(
        'TXT record values (SPF, DKIM hints, etc.). Empty when DNS failed or no TXT answers were returned.',
      ),
    dns_nxdomain: z
      .boolean()
      .nullable()
      .describe(
        'True when an A, MX, NS or TXT query for the supplied hostname returned NXDOMAIN for its terminal name. Excludes DMARC. Null when all four fail.',
      ),

    // Inferred signals
    ns_provider: z
      .string()
      .nullable()
      .describe(
        'Provider for record_owners.NS[0], inferred from the first NS target by known hostname or registrable label. Null when unknown or DNS failed.',
      ),
    mx_provider: z
      .string()
      .nullable()
      .describe(
        'Provider for record_owners.MX[0], inferred from the first MX target by known hostname or registrable label. Null when unknown, null MX, or DNS failed.',
      ),

    // Error signals
    rdap_source_error: z
      .string()
      .optional()
      .describe('Error message from the RDAP leg when it failed. Omitted on success.'),
    dns_source_error: z
      .string()
      .optional()
      .describe(
        'Failure of all four base DNS queries. Check dns_failed_queries for individual failures.',
      ),
  }),

  errors: [
    {
      reason: 'both_legs_failed',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'Both RDAP and DoH legs failed — no data could be retrieved.',
      recovery:
        'Check registration with whois_lookup_domain and retry individual record types with whois_get_dns to isolate each failure.',
    },
  ],

  async handler(input, ctx) {
    const normalized = requireDomainName(input.domain, 'registration');
    const domain = normalized.domain.toLowerCase();
    ctx.log.info('Domain dossier lookup', { domain });

    const rdap = getRdapService();
    let registrationDomain: string | undefined;
    // Only a parent request uses the remaining budget. Preserve completed exact evidence.
    const rdapCtx = { ...ctx, signal: AbortSignal.any([ctx.signal, AbortSignal.timeout(45_000)]) };
    const deadline = AbortSignal.timeout(48_000);
    const [rdapSettled, dnsSettled, discovery] = await Promise.allSettled([
      rdap.lookupDomain(normalized.domain, ctx).catch((error: unknown) => {
        ctx.signal.throwIfAborted();
        if (!isDomainNotFound(error)) throw error;
        const parent = icannRegistrableParent(domain);
        if (!parent || rdapCtx.signal.aborted) throw error;
        registrationDomain = parent;
        return rdap.lookupDomain(parent, rdapCtx);
      }),
      getDohService().lookup(normalized.domain, ['A', 'MX', 'NS', 'TXT'], ctx, deadline),
      lookupDmarc(domain, ctx, deadline),
    ]);
    ctx.signal.throwIfAborted();

    const rdapOk = rdapSettled.status === 'fulfilled';
    const dnsOk = dnsSettled.status === 'fulfilled';
    if (discovery.status === 'rejected') throw discovery.reason;
    if (
      !dnsOk &&
      dnsSettled.reason instanceof McpError &&
      (dnsSettled.reason.data?.reason === 'invalid_arguments' ||
        dnsSettled.reason.code === JsonRpcErrorCode.RequestCancelled)
    )
      throw dnsSettled.reason;
    const dmarc = discovery.value;
    const failedQueries = dnsOk
      ? (dnsSettled.value.failed_queries ?? [])
      : dnsSettled.reason instanceof DnsLookupFailure
        ? dnsSettled.reason.failures
        : [];
    const failures = 'failures' in dmarc ? [...failedQueries, ...dmarc.failures] : failedQueries;
    const failedTypes = new Set(failedQueries.map((query) => query.type));
    // A missing registry object is data, not a failed RDAP leg.
    const rdapNotFound = rdapSettled.status === 'rejected' && isDomainNotFound(rdapSettled.reason);
    const route = rdapOk
      ? rdapSettled.value.rdap_route
      : rdapSettled.reason instanceof McpError
        ? rdapSettled.reason.data?.rdap_route
        : undefined;
    const routed: Pick<NormalizedDomain, 'rdap_route'> =
      route === 'iana' || route === 'registry' ? { rdap_route: route } : {};

    if (!rdapOk && !rdapNotFound && !dnsOk) {
      const rdapError = String(rdapSettled.reason);
      const dnsError = String(dnsSettled.reason);
      const dnsData = dnsSettled.reason instanceof McpError ? dnsSettled.reason.data : undefined;
      throw ctx.fail(
        'both_legs_failed',
        `RDAP lookup for "${registrationDomain ?? domain}" failed. ${rdapError}\nDNS lookup for "${domain}" failed. ${dnsError}`,
        {
          ...(registrationDomain ? { registration_domain: registrationDomain } : {}),
          ...routed,
          rdap_error: rdapError,
          dns_error: dnsError,
          ...(dnsData?.retryable === false ? { retryable: false, recovery: dnsData.recovery } : {}),
        },
      );
    }

    // Build result from available legs
    let reg: NormalizedDomain | undefined;
    let rdapSourceError: string | undefined;

    if (rdapOk) {
      reg = rdapSettled.value;
    } else if (!rdapNotFound) {
      rdapSourceError =
        rdapSettled.reason instanceof Error
          ? rdapSettled.reason.message
          : String(rdapSettled.reason);
    }

    let dnsRecords: NormalizedDnsRecord[] = [];
    let dnsNxdomain: boolean | null = null;
    let dnsSourceError: string | undefined;

    if (dnsOk) {
      dnsRecords = dnsSettled.value.records;
      dnsNxdomain = dnsSettled.value.nxdomain;
    } else {
      dnsSourceError =
        dnsSettled.reason instanceof Error ? dnsSettled.reason.message : String(dnsSettled.reason);
    }

    const {
      A = [],
      NS = [],
      MX = [],
      TXT = [],
      CNAME = [],
    } = Object.groupBy(dnsRecords, (r) => r.type);

    const ageDays = reg ? (ageDaysFromCreated(reg.created_date) ?? null) : null;

    /**
     * Preserve the registered field as registry-record presence:
     * true for a record, false for RDAP 404, null for absent coverage or failure.
     */
    const registered: boolean | null = rdapNotFound
      ? false
      : rdapOk && reg
        ? reg.rdap_coverage
          ? true
          : null
        : null;

    return {
      ...normalized,
      domain,
      ...(registrationDomain ? { registration_domain: registrationDomain } : {}),
      ...routed,
      ...(reg?.coverage_note && { coverage_note: reg.coverage_note }),
      ...(reg?.transfer_date && { transfer_date: reg.transfer_date }),
      // RDAP 404 proves coverage, but only establishes registry-record absence.
      rdap_coverage: rdapNotFound ? true : rdapOk ? (reg?.rdap_coverage ?? null) : null,
      registered,
      registrar: reg?.registrar,
      registrar_abuse_email: reg?.registrar_abuse_email,
      registrar_abuse_phone: reg?.registrar_abuse_phone,
      created_date: reg?.created_date,
      expiry_date: reg?.expiry_date,
      age_days: ageDays,
      dnssec_signed: rdapOk ? (reg?.dnssec_signed ?? null) : null,
      privacy_redacted: rdapOk ? (reg?.registrant_redacted ?? null) : null,
      status: reg?.status ?? [],
      nameservers: reg?.nameservers ?? [],
      ...('dmarc_records' in dmarc ? dmarc : {}),
      ...(failures.length ? { dns_failed_queries: failures } : {}),
      ...(dnsOk
        ? {
            query_sources: dnsSettled.value.query_sources,
            aliases: CNAME.map(({ name, data }) => ({ name, target: data })),
            record_owners: {
              A: A.map((r) => r.name),
              MX: MX.map((r) => r.name),
              NS: NS.map((r) => r.name),
              TXT: TXT.map((r) => r.name),
            },
          }
        : {}),
      a_records: A.map((r) => r.data),
      mx_records: MX.map((r) => (r.data.trim() === '0 .' ? r.data : r.data.replace(/\.$/, ''))),
      ns_records: NS.map((r) => r.data.replace(/\.$/, '')),
      txt_records: TXT.map((r) => r.data),
      dns_nxdomain: dnsNxdomain,
      ns_provider: failedTypes.has('NS') ? null : (inferNsProvider(NS) ?? null),
      mx_provider: failedTypes.has('MX') ? null : (inferMxProvider(MX) ?? null),
      ...(rdapSourceError ? { rdap_source_error: rdapSourceError } : {}),
      ...(dnsSourceError ? { dns_source_error: dnsSourceError } : {}),
    };
  },

  format: (result) => {
    const lines: string[] = [];
    lines.push(`# Domain Dossier: ${result.domain}`);
    if (result.unicode_domain) lines.push(`**Unicode Display:** ${literal(result.unicode_domain)}`);

    // Registration section
    lines.push('\n## Registration');
    if (result.registration_domain)
      lines.push(`**Registration Domain:** ${literal(result.registration_domain)}`);
    lines.push(
      `**Registered (RDAP record):** ${result.registered === true ? 'Found' : result.registered === false ? 'Not found' : 'Unknown'}`,
    );
    if (result.rdap_route) lines.push(`**RDAP Route:** ${result.rdap_route}`);
    if (result.coverage_note) lines.push(`**Coverage Note:** ${literal(result.coverage_note)}`);
    if (result.transfer_date) lines.push(`**Registry Transfer:** ${literal(result.transfer_date)}`);
    if (result.rdap_coverage === null) {
      lines.push(`**RDAP:** Failed`);
    } else if (!result.rdap_coverage) {
      lines.push('**RDAP Coverage:** None — no known server for this TLD');
    } else {
      if (result.created_date) lines.push(`**Created:** ${literal(result.created_date)}`);
      if (result.expiry_date) lines.push(`**Expires:** ${literal(result.expiry_date)}`);
      if (result.age_days !== null) lines.push(`**Age:** ${result.age_days} days`);
      lines.push(
        `**DNSSEC:** ${result.dnssec_signed ? 'Signed' : result.dnssec_signed === false ? 'Not signed' : 'Unknown'}`,
      );
      lines.push(
        `**Privacy Redacted:** ${result.privacy_redacted ? 'Yes' : result.privacy_redacted === false ? 'No' : 'Unknown'}`,
      );
      if (result.status.length > 0)
        lines.push(`**Status:** ${result.status.map(literal).join(', ')}`);
      if (result.nameservers.length > 0)
        lines.push(`**Nameservers (RDAP):** ${result.nameservers.map(literal).join(', ')}`);
    }
    if (result.registrar) lines.push(`**Registrar:** ${literal(result.registrar)}`);
    if (result.registrar_abuse_email)
      lines.push(`**Registrar Abuse Email:** ${literal(result.registrar_abuse_email)}`);
    if (result.registrar_abuse_phone)
      lines.push(`**Registrar Abuse Phone:** ${literal(result.registrar_abuse_phone)}`);
    if (result.rdap_coverage !== true) {
      lines.push('**DNSSEC:** Unknown', '**Privacy Redacted:** Unknown');
    }
    if (result.rdap_source_error)
      lines.push(`**RDAP Error:** ${literal(result.rdap_source_error)}`);

    // DNS section
    lines.push('\n## DNS');
    if (result.query_sources) lines.push(formatQuerySources(result.query_sources));
    if (result.dns_failed_queries) lines.push(...formatFailedQueries(result.dns_failed_queries));
    if (result.dns_source_error) {
      lines.push(`**DNS:** Failed — ${literal(result.dns_source_error)}`);
    } else if (result.dns_nxdomain) {
      lines.push('**NXDOMAIN:** At least one query returned NXDOMAIN for its terminal name.');
    }
    for (const { name, target } of result.aliases ?? []) {
      lines.push(`**CNAME:** ${literal(name)} → ${literal(target)}`);
    }
    const owners = result.record_owners;
    const ownerLabel = (owner: string | undefined) =>
      owner === undefined ? '' : ` (owner ${literal(owner)})`;
    for (const [type, values] of [
      ['A', result.a_records],
      ['NS', result.ns_records],
      ['MX', result.mx_records],
    ] as const) {
      for (const [index, value] of values.entries()) {
        const owner = owners?.[type][index];
        lines.push(`**${type}:** ${literal(value)}${ownerLabel(owner)}`);
        if (type === 'MX' && value.trim() === '0 .' && owner !== undefined)
          lines.push(`**Null MX:** ${literal(owner)} explicitly accepts no mail.`);
      }
    }
    lines.push(
      ...formatTxt(result.txt_records.map((data, index) => ({ data, name: owners?.TXT[index] }))),
    );
    if (result.dmarc_records) {
      lines.push(
        result.dmarc_domain
          ? `**DMARC:** ${literal(result.dmarc_domain)}`
          : '**DMARC:** No matching TXT at the queried names.',
      );
      for (const value of result.dmarc_records) lines.push(fencedLiteral(value));
    }

    // Inferred signals
    lines.push('\n## Signals');
    const mailUnknown =
      result.dns_source_error || result.dns_failed_queries?.some((query) => query.type === 'MX');
    lines.push(
      `**NS Provider:** ${literal(result.ns_provider ?? 'Unknown')}${ownerLabel(owners?.NS[0])}`,
    );
    lines.push(
      `**Mail Provider:** ${literal(result.mx_provider ?? (mailUnknown ? 'Unknown' : 'None / Unknown'))}${ownerLabel(owners?.MX[0])}`,
    );

    return [{ type: 'text', text: lines.join('\n') }];
  },
});
