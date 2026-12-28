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
  .describe('Extended DNS errors reported by resolvers during this query.');

/** DNS status is absent for transport failures, even when HTTP supplied a status. */
export const failedQueriesSchema = z
  .array(
    z
      .object({
        name: z.string().describe('DNS owner requested, including any _dmarc prefix.'),
        type: z
          .enum(Object.keys(DNS_TYPE_NUMBERS) as DnsRecordType[])
          .describe('Requested type that failed.'),
        resolver: resolver
          .nullable()
          .describe('Last resolver attempted, null if the query could not be sent.'),
        message: z
          .string()
          .describe('Final failure diagnosis. See extended_errors for resolver diagnostics.'),
        retryable: z.boolean().describe('Whether another attempt might succeed.'),
        status: z.number().optional().describe('Final DNS response code, when available.'),
        truncated: z.boolean().optional().describe('Final DNS truncation flag, when available.'),
        extended_errors: extendedErrorsSchema.optional(),
      })
      .describe('A failed query, distinct from a successful empty answer.'),
  )
  .optional()
  .describe('Unanswered queries in request order. Missing records for these queries are unknown.');

/** Keep resolver evidence beside its failed query. */
export function formatFailedQueries(
  failures: NonNullable<z.infer<typeof failedQueriesSchema>>,
): string[] {
  return failures.map(
    ({ name, type, resolver, message, retryable, status, truncated, extended_errors }) => {
      const details = [resolver ?? 'not sent', retryable ? 'retryable' : 'not retryable'];
      if (status !== undefined) details.push(`RCODE ${status}`);
      if (truncated !== undefined) details.push(`truncated: ${truncated}`);
      const evidence = extended_errors ? ` — ${formatExtendedErrors(extended_errors)}` : '';
      return `**Failed ${type}:** ${literal(name)} (${details.join(', ')}) — ${literal(message)}${evidence}`;
    },
  );
}

/** One attribution entry per answered type, including negative replies. */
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
  .describe('One entry per unique answered type, in first-requested order.');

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
