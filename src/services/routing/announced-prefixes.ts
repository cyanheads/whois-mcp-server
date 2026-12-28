/**
 * @fileoverview RIPEstat announced-prefixes snapshots, shared across pages of a normalized ASN.
 * @module services/routing/announced-prefixes
 */
import { type Context, z } from '@cyanheads/mcp-ts-core';
import { McpError, serviceUnavailable } from '@cyanheads/mcp-ts-core/errors';
import { BoundedCache, fetchWithTimeout } from '@cyanheads/mcp-ts-core/utils';
import { validateIp } from '@/services/rdap/rdap-service.js';

const source = 'https://stat.ripe.net/data/announced-prefixes/data.json';
const timestamp = z.iso.datetime({ local: true, offset: true });
const envelope = z.object({
  status: z.literal('ok'),
  status_code: z.literal(200).optional(),
  data: z.object({
    resource: z.string(),
    query_endtime: timestamp,
    query_starttime: timestamp,
    prefixes: z.array(
      z.object({
        prefix: z.string(),
        timelines: z.array(z.object({ starttime: timestamp, endtime: timestamp })).min(1),
      }),
    ),
  }),
});

interface Snapshot {
  observed_at: string;
  prefixes: string[];
}

// RIPEstat also emits UTC timestamps without a zone suffix.
function instant(time: string) {
  return Date.parse(/[Z+-]/.test(time.slice(10)) ? time : `${time}Z`);
}

function snapshot(raw: unknown, asn: string): Snapshot {
  const parsed = envelope.safeParse(raw);
  const invalid = () =>
    serviceUnavailable('RIPEstat returned invalid or mismatched announcement data.');
  if (!parsed.success) throw invalid();
  const { resource, prefixes, query_endtime, query_starttime } = parsed.data.data;
  const end = instant(query_endtime);
  if ((resource !== asn.slice(2) && resource !== asn) || instant(query_starttime) > end)
    throw invalid();
  const active = new Map<
    string,
    { text: string; width: number; address: bigint; length: number }
  >();
  for (const { prefix, timelines } of prefixes) {
    const ip = validateIp(prefix);
    if (!ip.valid || !ip.hasCidr) throw invalid();
    const { width, queryValue: address, prefix: length } = ip;
    if ((address & ((1n << BigInt(width - length)) - 1n)) !== 0n) throw invalid();
    let visible = false;
    for (const interval of timelines) {
      const start = instant(interval.starttime);
      const stop = instant(interval.endtime);
      if (start > stop) throw invalid();
      if (start <= end && stop >= end) visible = true;
    }
    if (visible)
      active.set(`${width}:${address}/${length}`, { text: prefix, width, address, length });
  }
  return {
    observed_at: query_endtime,
    prefixes: [...active.values()]
      .sort((a, b) => a.width - b.width || Number(a.address - b.address) || a.length - b.length)
      .map((item) => item.text),
  };
}

/** Cache only complete validated inventories. A failed lookup has no known total. */
export class AnnouncedPrefixes {
  private readonly snapshots = new BoundedCache<Snapshot>({
    name: 'ripe_announced_prefixes',
    ttlMs: 8 * 60 * 60 * 1000,
    maxBytes: 16 * 1024 * 1024,
  });

  async page(asn: string, offset: number, requested: number, ctx: Context) {
    const limit = Math.min(requested, 10000);
    const metadata = {
      source,
      ...(limit < requested ? { notice: 'prefix_limit reduced to 10000.' } : {}),
    };
    try {
      const { prefixes, observed_at } = await this.snapshots.getOrLoad(
        asn,
        async (signal) => {
          const response = await fetchWithTimeout(`${source}?resource=${asn}`, 10000, ctx, {
            signal,
            headers: { Accept: 'application/json' },
          });
          return snapshot(await response.json(), asn);
        },
        { signal: ctx.signal },
      );
      ctx.signal.throwIfAborted();
      const total = prefixes.length;
      const next = offset + limit;
      return {
        ...metadata,
        status: total ? ('found' as const) : ('not_found' as const),
        total,
        observed_at,
        prefixes: prefixes.slice(offset, next),
        ...(next < total ? { next_offset: next } : {}),
      };
    } catch (error) {
      ctx.signal.throwIfAborted();
      if (!(error instanceof McpError || error instanceof SyntaxError)) throw error;
      return {
        ...metadata,
        status: 'failed' as const,
        total: null,
        prefixes: [],
        source_error: error instanceof McpError ? error.message : 'RIPEstat returned invalid JSON.',
      };
    }
  }
}
