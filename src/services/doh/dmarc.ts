/**
 * @fileoverview Discover published DMARC TXT evidence separately from base DNS and registration.
 * @module services/doh/dmarc
 */
import type { Context } from '@cyanheads/mcp-ts-core';
import { icannRegistrableParent } from '@/services/rdap/rdap-service.js';
import { DnsLookupFailure, getDohService } from './doh-service.js';
import type { FailedDnsQuery, NormalizedDnsRecord } from './types.js';

/** Concatenate DNS presentation strings only for classification. Never rewrite the reported RDATA. */
function matchesVersion(raw: string): boolean {
  let value = raw;
  if (raw.startsWith('"')) {
    const chunks = /"((?:[^"\\]|\\.)*)"[ \t]*/y;
    value = '';
    while (chunks.lastIndex < raw.length) {
      const chunk = chunks.exec(raw);
      if (!chunk) return false;
      value += chunk[1];
    }
  }
  return /^[vV][ \t]*=[ \t]*DMARC1(?:[ \t]*;|$)/.test(value);
}

/** A resolver can supply a CNAME chain and its terminal TXT in the same answer. */
function matchesFor(owner: string, records: NormalizedDnsRecord[]): string[] | undefined {
  const canonical = (name: string) => name.toLowerCase().replace(/\.$/, '');
  const links = new Map<string, string | null>();
  for (const row of records) {
    if (row.type !== 'CNAME') continue;
    const source = canonical(row.name);
    const target = canonical(row.data);
    const previous = links.get(source);
    links.set(source, previous === undefined || previous === target ? target : null);
  }
  const visited = new Set<string>();
  let name = owner;
  while (links.has(name)) {
    const target = links.get(name);
    if (!target || visited.has(name)) return;
    visited.add(name);
    name = target;
  }
  return records
    .filter((row) => row.type === 'TXT' && canonical(row.name) === name && matchesVersion(row.data))
    .map((row) => row.data);
}

type Discovery =
  { dmarc_records: string[]; dmarc_domain?: string } | { failures: FailedDnsQuery[] };

/** One ICANN-parent fallback after successful absence. This is not effective-policy evaluation. */
export async function lookupDmarc(
  domain: string,
  ctx: Context,
  deadline: AbortSignal,
): Promise<Discovery> {
  for (const subject of [domain, icannRegistrableParent(domain)]) {
    if (!subject) break;
    ctx.signal.throwIfAborted();
    const name = `_dmarc.${subject}`;
    if (name.length > 253 || deadline.aborted) {
      return {
        failures: [
          {
            name,
            type: 'TXT',
            resolver: null,
            retryable: deadline.aborted,
            message: deadline.aborted
              ? 'DNS lookup deadline expired.'
              : 'DMARC owner exceeds the DNS name length limit.',
          },
        ],
      };
    }
    try {
      const response = await getDohService().lookup(name, ['TXT'], ctx, deadline);
      const matches = matchesFor(name, response.records);
      if (!matches)
        return {
          failures: [
            {
              name,
              type: 'TXT',
              resolver: response.source,
              message: 'DMARC CNAME chain is cyclic or ambiguous.',
              retryable: false,
            },
          ],
        };
      if (!response.nxdomain && matches.length)
        return { dmarc_records: matches, dmarc_domain: subject };
    } catch (error) {
      ctx.signal.throwIfAborted();
      if (!(error instanceof DnsLookupFailure)) throw error;
      return { failures: error.failures };
    }
  }
  return { dmarc_records: [] };
}
