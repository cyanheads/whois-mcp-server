/**
 * @fileoverview DNS-over-HTTPS service — Cloudflare primary (1.1.1.1), NextDNS fallback.
 * CAA records always use NextDNS because Cloudflare returns raw hex wire format for them.
 * @module services/doh/doh-service
 */

import { type Context, z } from '@cyanheads/mcp-ts-core';
import type { AppConfig } from '@cyanheads/mcp-ts-core/config';
import {
  JsonRpcErrorCode,
  McpError,
  serviceUnavailable,
  timeout,
} from '@cyanheads/mcp-ts-core/errors';
import type { StorageService } from '@cyanheads/mcp-ts-core/storage';
import { defaultIsTransient, fetchWithTimeout, withRetry } from '@cyanheads/mcp-ts-core/utils';
import { getServerConfig } from '@/config/server-config.js';
import { rethrowWithHttpRecovery } from '@/services/http-recovery.js';
import {
  DNS_TYPE_NUMBERS,
  type DnsLookupResult,
  type DnsQuerySource,
  type DnsRecordType,
  type DnsResolver,
  type DohResponse,
  dohResponseSchema,
  type ExtendedDnsError,
  type FailedDnsQuery,
  type NormalizedDnsRecord,
  type PtrLookupResult,
} from './types.js';

const ENDPOINTS = {
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  nextdns: 'https://dns.nextdns.io',
};

const TYPE_NUM_TO_NAME = new Map<number, DnsRecordType>(
  (Object.keys(DNS_TYPE_NUMBERS) as DnsRecordType[]).map((type) => [DNS_TYPE_NUMBERS[type], type]),
);

const DNSSEC_RECOVERY = {
  retryable: false,
  recovery: {
    hint: 'Query DS alone with whois_get_dns for the zone named in the diagnostic. DNSKEY may fail under the same validation conditions. Compare DS with registry dnssec_signed from whois_lookup_domain when available. Neither alone establishes validation.',
  },
};

/** An EDE is a 16-bit code. Free text outside the resolver's EDE prefix is not evidence. */
function parseErrors(comment: unknown, resolver: DnsResolver): ExtendedDnsError[] {
  const errors: ExtendedDnsError[] = [];
  for (const item of Array.isArray(comment) ? comment : [comment]) {
    if (typeof item !== 'string') continue;
    const match = /^EDE\((\d{1,5})\): ?/.exec(item);
    if (!match) continue;
    const code = Number(match[1]);
    if (code <= 65535) errors.push({ resolver, code, text: item.slice(match[0].length) });
  }
  return errors;
}

function withDiagnostics(message: string, details: ExtendedDnsError[]): string {
  return `${message}${details.map(({ resolver, code, text }) => ` ${resolver} EDE(${code}): ${text}`).join('')}`;
}

interface QueryResult {
  attribution: DnsQuerySource;
  nxdomain: boolean;
  records: NormalizedDnsRecord[];
}

const answers = z.array(z.looseObject({ type: z.uint32().max(65535) }));
const recordFields = z.object({ name: z.string().min(1), TTL: z.uint32(), data: z.string() });

/** Only supported RR types need an interpretable payload. */
function parseRecords(answer: unknown): NormalizedDnsRecord[] {
  const records: NormalizedDnsRecord[] = [];
  for (const row of answers.parse(answer ?? [])) {
    const type = TYPE_NUM_TO_NAME.get(row.type);
    if (!type) continue;
    const { name, TTL, data } = recordFields.parse(row);
    records.push({ type, name, ttl: TTL, data });
  }
  return records;
}

/** Keep diagnostics local to one requested type, even when other types finish between attempts. */
async function queryType(
  domain: string,
  type: DnsRecordType,
  ctx: Context,
  signal: AbortSignal,
): Promise<QueryResult | { failure: McpError; validationFailed: boolean; detail: FailedDnsQuery }> {
  const config = getServerConfig();
  const diagnostics = new Map<string, ExtendedDnsError>();
  let validationFailed = false;
  const query = (source: DnsResolver): Promise<QueryResult> => {
    const url = `${ENDPOINTS[source]}?name=${encodeURIComponent(domain)}&type=${type}`;
    return withRetry(
      async () => {
        signal.throwIfAborted();
        const reply = await fetchWithTimeout(url, config.dohTimeoutMs, ctx, {
          headers: { Accept: 'application/dns-json' },
          signal,
        }).catch(rethrowWithHttpRecovery);
        let data: DohResponse | undefined;
        try {
          data = dohResponseSchema.parse(await reply.json());
          signal.throwIfAborted();
          if (!data.TC && (data.Status === 0 || data.Status === 3)) {
            return {
              records: parseRecords(data.Answer),
              nxdomain: data.Status === 3,
              attribution: {
                type,
                source,
                dnssec_validated: typeof data.AD === 'boolean' ? data.AD : null,
                ...(diagnostics.size ? { extended_errors: [...diagnostics.values()] } : {}),
              },
            };
          }
        } catch (error) {
          ctx.signal.throwIfAborted();
          if (!(error instanceof SyntaxError || error instanceof z.ZodError)) throw error;
          // Parser messages can quote provider body fragments. Only relay verified DNS fields.
          throw serviceUnavailable(
            `DNS ${type} query via ${source} failed: malformed resolver response.`,
            {
              reason: 'dns_response_failed',
              type,
              resolver: source,
              ...(data && { status: data.Status, truncated: data.TC === true }),
              retryable: false,
              recovery: validationFailed
                ? DNSSEC_RECOVERY.recovery
                : {
                    hint: 'Check this record type with another resolver or query the remaining types separately.',
                  },
            },
          );
        }

        const errors = parseErrors(data.Comment, source);
        for (const error of errors) diagnostics.set(JSON.stringify(error), error);
        const rejected =
          !data.TC && data.Status === 2 && errors.some(({ code }) => code >= 6 && code <= 12);
        validationFailed ||= rejected;
        const reason = data.TC ? 'truncated response' : `RCODE ${data.Status}`;
        throw serviceUnavailable(`DNS ${type} query via ${source} failed: ${reason}.`, {
          reason: 'dns_response_failed',
          type,
          resolver: source,
          status: data.Status,
          truncated: data.TC === true,
          ...(rejected ? DNSSEC_RECOVERY : {}),
        });
      },
      {
        operation: `doh.fetchSingleType.${source}`,
        context: ctx,
        maxRetries: config.dohMaxRetries,
        baseDelayMs: 500,
        signal,
      },
    );
  };

  let resolver: DnsResolver = type === 'CAA' ? 'nextdns' : 'cloudflare';
  try {
    if (resolver === 'cloudflare') {
      try {
        return await query(resolver);
      } catch (error) {
        signal.throwIfAborted();
        if (
          !(error instanceof McpError) ||
          error.code === JsonRpcErrorCode.RequestCancelled ||
          error.data?.reason === 'invalid_arguments'
        )
          throw error;
        resolver = 'nextdns';
      }
    }
    return await query(resolver);
  } catch (cause) {
    ctx.signal.throwIfAborted();
    const error = signal.aborted
      ? timeout('DNS lookup deadline expired.', undefined, { cause })
      : cause;
    if (
      !(error instanceof McpError) ||
      error.code === JsonRpcErrorCode.RequestCancelled ||
      error.data?.reason === 'invalid_arguments'
    )
      throw error;
    const dns = error.data?.reason === 'dns_response_failed' ? error.data : undefined;
    const details = [...diagnostics.values()];
    // Attach diagnostics after retries. A transport failure retains its own code and recovery.
    const failure = new McpError(
      error.code,
      withDiagnostics(error.message, details),
      {
        ...error.data,
        type,
        resolver,
        ...(details.length ? { extended_errors: details } : {}),
        ...(dns && validationFailed ? DNSSEC_RECOVERY : {}),
        ...(error.code === JsonRpcErrorCode.Timeout && error.data?.status === undefined
          ? {
              reason: 'dns_response_failed',
              retryable: true,
              recovery: { hint: 'Retry the timed out DNS query later or use another resolver.' },
            }
          : {}),
      },
      { cause: error },
    );
    return {
      failure,
      validationFailed,
      detail: {
        name: domain,
        type,
        resolver,
        message: error.message,
        retryable: defaultIsTransient(failure),
        ...(typeof dns?.status === 'number' ? { status: dns.status } : {}),
        ...(typeof dns?.truncated === 'boolean' ? { truncated: dns.truncated } : {}),
        ...(details.length ? { extended_errors: details } : {}),
      },
    };
  }
}

function normalize(name: string): string {
  return name.toLowerCase().replace(/\.$/, '');
}

/** Pair the nth copy in one reply with the nth copy in other replies. Never merge within a reply. */
function collectRecords(replies: QueryResult[]): NormalizedDnsRecord[] {
  const records: NormalizedDnsRecord[] = [];
  const aliases = new Map<string, NormalizedDnsRecord[]>();
  for (const reply of replies) {
    const occurrences = new Map<string, number>();
    for (const record of reply.records) {
      if (record.type === 'CNAME' && replies.length > 1) {
        const key = JSON.stringify([normalize(record.name), normalize(record.data)]);
        const index = occurrences.get(key) ?? 0;
        occurrences.set(key, index + 1);
        const copies = aliases.get(key) ?? [];
        const previous = copies[index];
        if (previous) {
          previous.ttl = Math.min(previous.ttl, record.ttl);
          continue;
        }
        copies.push(record);
        aliases.set(key, copies);
      }
      records.push(record);
    }
  }
  return records;
}

/** The preferred diagnosis is the public error. Partial dossiers also need every failed query. */
export class DnsLookupFailure extends McpError {
  readonly failures: FailedDnsQuery[];
  constructor(primary: McpError, failures: FailedDnsQuery[]) {
    super(primary.code, primary.message, primary.data, { cause: primary });
    this.failures = failures;
  }
}

export class DohService {
  /** Resolve unique types in parallel but project replies in first-requested order. */
  async lookup(
    domain: string,
    types: DnsRecordType[],
    ctx: Context,
    deadline = AbortSignal.timeout(45_000),
  ): Promise<DnsLookupResult> {
    ctx.signal.throwIfAborted();
    const signal = AbortSignal.any([ctx.signal, deadline]);
    const results = await Promise.all(
      [...new Set(types)].map((type) => queryType(domain, type, ctx, signal)),
    );
    ctx.signal.throwIfAborted();
    // Expected upstream errors compete in request order. Cancellation still rejects immediately.
    const replies: QueryResult[] = [];
    const failures: FailedDnsQuery[] = [];
    let firstFailure: McpError | undefined;
    let validationFailure: McpError | undefined;
    for (const result of results) {
      if ('failure' in result) {
        failures.push(result.detail);
        if (result.validationFailed) validationFailure ??= result.failure;
        firstFailure ??= result.failure;
      } else replies.push(result);
    }
    if (!replies.length && firstFailure)
      throw new DnsLookupFailure(validationFailure ?? firstFailure, failures);
    const querySources = replies.map((reply) => reply.attribution);
    return {
      domain,
      nxdomain: replies.some((reply) => reply.nxdomain),
      records: collectRecords(replies),
      source: querySources.some((query) => query.source === 'cloudflare')
        ? 'cloudflare'
        : 'nextdns',
      query_sources: querySources,
      ...(failures.length ? { failed_queries: failures } : {}),
    };
  }

  /**
   * Perform a reverse DNS (PTR) lookup for an IP address.
   * IPv4: reverses octets + .in-addr.arpa
   * IPv6: reverses nibbles + .ip6.arpa
   * Follows reachable aliases under one deadline; distinguishes absence from failure.
   */
  async ptrLookup(ptrName: string, ctx: Context): Promise<PtrLookupResult> {
    const signal = AbortSignal.any([
      ctx.signal,
      AbortSignal.timeout(getServerConfig().dohTimeoutMs),
    ]);
    const ptrCtx = { ...ctx, signal };
    const evidence: { ptr_extended_errors?: ExtendedDnsError[] } = {};
    let owner = normalize(ptrName);
    let hops = 0;
    const visited = new Set([owner]);
    try {
      while (true) {
        signal.throwIfAborted();
        const result = await this.lookup(owner, ['PTR'], ptrCtx);
        const errors = result.query_sources[0]?.extended_errors;
        if (errors) {
          evidence.ptr_extended_errors ??= [];
          for (const error of errors) evidence.ptr_extended_errors.push(error);
        }
        if (result.nxdomain) return { ...evidence, ptr: null, ptr_status: 'not_found' };
        let followed = false;
        while (true) {
          const ptr = result.records.find(
            (record) => record.type === 'PTR' && normalize(record.name) === owner,
          );
          if (ptr) return { ...evidence, ptr: normalize(ptr.data), ptr_status: 'found' };
          const alias = result.records.find(
            (record) => record.type === 'CNAME' && normalize(record.name) === owner,
          );
          if (!alias) break;
          const target = normalize(alias.data);
          if (visited.has(target) || hops === 5)
            throw serviceUnavailable('Reverse DNS alias loop or five-transition limit reached.');
          visited.add(target);
          owner = target;
          hops++;
          followed = true;
        }
        if (!followed) return { ...evidence, ptr: null, ptr_status: 'not_found' };
      }
    } catch (error) {
      ctx.signal.throwIfAborted();
      return {
        ptr: null,
        ...evidence,
        ptr_status: 'failed',
        ptr_source_error: error instanceof Error ? error.message : String(error),
      };
    }
  }
}

// ─── Init/accessor pattern ────────────────────────────────────────────────────

let _service: DohService | undefined;

export function initDohService(_config: AppConfig, _storage: StorageService): void {
  _service = new DohService();
}

export function getDohService(): DohService {
  if (!_service) {
    throw new Error('DohService not initialized — call initDohService() in setup()');
  }
  return _service;
}
