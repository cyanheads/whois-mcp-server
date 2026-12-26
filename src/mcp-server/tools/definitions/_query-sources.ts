/**
 * @fileoverview Resolver provenance and diagnostics shared by DNS consumers.
 * @module mcp-server/tools/definitions/_query-sources
 */
import { z } from '@cyanheads/mcp-ts-core';
import {
  DNS_TYPE_NUMBERS,
  type DnsRecordType,
  type ExtendedDnsError,
} from '@/services/doh/types.js';
import { literal } from './_literal.js';

const resolver = z.enum(['cloudflare', 'nextdns']);

/** Failed attempts never displace attribution to the answering resolver. */
export const extendedErrorsSchema = z
  .array(
    z
      .object({
        resolver: resolver.describe('Resolver that reported this extended DNS error.'),
        code: z.number().int().describe('Extended DNS Error code.'),
        text: z.string().describe('Literal diagnostic text following the EDE prefix.'),
      })
      .describe('A diagnostic from a failed DNS response.'),
  )
  .describe('Extended DNS errors reported before a retry or fallback succeeded.');

/** One attribution entry per requested type, including negative replies. */
export const querySourcesSchema = z
  .array(
    z
      .object({
        type: z
          .enum(Object.keys(DNS_TYPE_NUMBERS) as DnsRecordType[])
          .describe('Requested DNS record type, which may differ from an answer type.'),
        source: resolver.describe(
          'Resolver whose successful response was consumed, including empty answers and NXDOMAIN.',
        ),
        dnssec_validated: z
          .boolean()
          .nullable()
          .describe(
            'Answering resolver AD flag. True asserts authenticated data, false makes no assertion, null means unavailable.',
          ),
        extended_errors: extendedErrorsSchema.optional(),
      })
      .describe('Resolver attribution for one requested type.'),
  )
  .describe('One entry per unique requested type, in first-requested order.');

/** Preserve provider diagnostics literally even when they contain Markdown. */
export function formatExtendedErrors(errors: ExtendedDnsError[]): string {
  return `**Prior DNS errors:** ${errors.map(({ resolver, code, text }) => `${resolver} EDE(${code}): ${literal(text)}`).join(', ')}`;
}

/** Keep each fallback warning beside the query it affected. */
export function formatQuerySources(sources: z.infer<typeof querySourcesSchema>): string {
  const lines = sources.map((query) => {
    const label = `${query.type}: ${query.source} (AD: ${query.dnssec_validated ?? 'unknown'})`;
    if (!query.extended_errors) return label;
    const fallback = query.extended_errors.some((error) => error.resolver !== query.source);
    return `${label} — ${fallback ? 'fallback' : 'retry'} — ${formatExtendedErrors(query.extended_errors)}`;
  });
  return `**Query sources:** ${lines.join(', ')}`;
}
