/**
 * @fileoverview Optional routing lookup contracts through real services and the HTTP boundary.
 * @module tests/tools/routing-contracts.test
 */
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { whoisLookupAsn } from '@/mcp-server/tools/definitions/whois-lookup-asn.tool.js';
import { whoisLookupIp } from '@/mcp-server/tools/definitions/whois-lookup-ip.tool.js';
import { textOf, upstream } from '../helpers/upstream.js';

let http: ReturnType<typeof upstream>;
afterEach(() => {
  http?.restore();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('optional routing characterization', () => {
  it.each([
    ['8.8.8.8', '1.1.1.0/24', 'failed'],
    ['8.8.8.8', '2001:4860::/32', 'failed'],
    ['2001:4860:4860::8888', '8.8.8.0/24', 'failed'],
    ['8.8.8.8', '0.0.0.0/0', 'found'],
    ['8.8.8.8', '8.8.8.8/32', 'found'],
    ['8.8.8.8', '8.8.8.9/32', 'failed'],
    ['::ffff:8.8.8.8', '8.8.8.0/24', 'found'],
    ['2001:4860:4860::8888', '::/0', 'found'],
    ['2001:4860:4860::8888', '2001:4860:4860::8888/128', 'found'],
    ['2001:4860:4860::8888', '2001:4860:4860::8889/128', 'failed'],
  ])('validates that %s belongs to observed %s', async (ip, prefix, status) => {
    http = upstream({
      routing: () => Response.json({ status: 'ok', data: { prefix, asns: ['15169'] } }),
    });
    const result = await runToolContract(whoisLookupIp, { ip, include_routing: true });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      ip,
      name: 'EXAMPLE',
      ptr_status: 'not_found',
      routing: { status, prefix: status === 'found' ? prefix : null },
    });
    if (status === 'failed') {
      expect(result.structuredContent).toHaveProperty('routing.source_error');
      expect(result.structuredContent).toHaveProperty('routing.recovery');
    }
  });
  it.each([
    ['8.8.8.8/00024', '8.8.8.8', '8.8.8.0/24'],
    ['::ffff:8.8.8.8/00128', '8.8.8.8', '8.8.8.0/24'],
    ['2001:4860:4860::8888/00064', '2001:4860:4860::8888', '2001:4860::/32'],
  ])('uses parsed base for %s and preserves every origin', async (ip, base, prefix) => {
    http = upstream({
      routing: () =>
        Response.json({ status: 'ok', data: { prefix, asns: ['15169', '0003356', '4294967295'] } }),
    });
    const result = await runToolContract(whoisLookupIp, { ip, include_routing: true });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      ip,
      routing: {
        status: 'found',
        prefix,
        origin_asns: ['AS15169', 'AS3356', 'AS4294967295'],
        next_tool: 'whois_lookup_asn',
        source: 'https://stat.ripe.net/data/network-info/data.json',
        snapshot_basis: expect.stringContaining('eight hours'),
      },
    });
    for (const asn of ['AS15169', 'AS3356', 'AS4294967295']) {
      expect(whoisLookupAsn.input.safeParse({ asn }).success).toBe(true);
      expect(textOf(result)).toContain(asn);
    }
    expect(textOf(result)).toContain(prefix);
    expect(textOf(result)).toContain('separate from registry ownership');
    expect(textOf(result)).toContain('eight hours');
    const routingCalls = http.calls.filter(
      (call) => new URL(call.request.url).hostname === 'stat.ripe.net',
    );
    expect(routingCalls).toHaveLength(1);
    expect(new URL(routingCalls[0]!.request.url).searchParams.get('resource')).toBe(base);
    expect(http.calls).toHaveLength(4);
  });
  it('distinguishes successful routing absence from optional failure', async () => {
    http = upstream({
      routing: () => Response.json({ status: 'ok', data: { prefix: '', asns: [] } }),
    });
    const result = await runToolContract(whoisLookupIp, {
      ip: '192.0.2.231',
      include_routing: true,
    });
    expect(result.structuredContent).toMatchObject({
      routing: { status: 'not_found', prefix: null, origin_asns: [] },
    });
    expect(result.structuredContent).not.toHaveProperty('routing.source_error');
    expect(textOf(result)).toContain('Routing Status:** not_found');
    expect(textOf(result)).toContain('whois_lookup_asn');
  });
  it.each(['2001:::1', '192.168.1.1'])(
    'never starts optional work for invalid/excluded %s',
    async (ip) => {
      http = upstream();
      const result = await runToolContract(whoisLookupIp, { ip, include_routing: true });
      expect(result.isError).toBe(true);
      expect(http.calls).toHaveLength(0);
    },
  );
  it('starts no optional work after primary RDAP failure', async () => {
    http = upstream({ rdap: () => new Response(null, { status: 404 }) });
    const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8', include_routing: true });
    expect(result.structuredContent).toMatchObject({ error: { data: { reason: 'ip_not_found' } } });
    expect(http.calls).toHaveLength(2);
  });
  it.each([
    null,
    [],
    {},
    { status: 'error', data: {} },
    { status: 'ok', data: { prefix: '', asns: ['15169'] } },
    { status: 'ok', data: { prefix: 'bad', asns: ['15169'] } },
    { status: 'ok', data: { prefix: '8.8.8.0/24', asns: ['0'] } },
  ])('retains registry/PTR after malformed optional source %j', async (body) => {
    http = upstream({
      routing: () => Response.json(body),
      dns: (_type, url) =>
        Response.json({
          Status: 0,
          Answer: [{ name: url.searchParams.get('name'), type: 12, TTL: 30, data: 'dns.example.' }],
        }),
    });
    const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8', include_routing: true });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      name: 'EXAMPLE',
      ptr: 'dns.example',
      routing: {
        status: 'failed',
        prefix: null,
        origin_asns: [],
        source_error: expect.any(String),
        recovery: expect.any(String),
      },
    });
    expect(textOf(result)).toContain('Routing Status:** failed');
    expect(textOf(result)).toContain('Routing Recovery:');
    expect(http.calls).toHaveLength(4);
  });
  it('returns routing detail only when explicitly enabled (#32)', async () => {
    http = upstream();
    const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8', include_routing: true });
    expect(result.structuredContent).toHaveProperty('routing');
    expect(textOf(result)).toContain('whois_lookup_asn');
  });
  it.each([{}])('keeps the default dependency path for %j', async (options) => {
    http = upstream();
    const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8', ...options });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).not.toHaveProperty('routing');
    expect(http.calls.map((call) => new URL(call.request.url).hostname)).toEqual([
      'data.iana.org',
      'rdap.test',
      'cloudflare-dns.com',
    ]);
  });
  it('accepts explicit false without adding dependencies (#32)', async () => {
    http = upstream();
    const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8', include_routing: false });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).not.toHaveProperty('routing');
    expect(http.calls).toHaveLength(3);
  });
});

describe('ASN routing boundaries', () => {
  it.each([1, 112, 23455, 23457, 64495, 65552, 4199999999])(
    'keeps public AS%i eligible',
    async (n) => {
      http = upstream();
      const result = await runToolContract(whoisLookupAsn, { asn: ` as +000${n}\n` });
      expect(result.structuredContent).toMatchObject({ asn: `AS${n}`, rir: 'ARIN' });
      expect(result.structuredContent).not.toHaveProperty('announced');
      expect(http.calls).toHaveLength(2);
    },
  );
});

describe('ASN announcements', () => {
  const starttime = '2026-12-13T16:00:00';
  const endtime = '2026-12-27T16:00:00';
  const active = { starttime, endtime };
  const withdrawn = { starttime, endtime: '2026-12-15T00:00:00' };
  const row = (prefix: string, timelines = [active]) => ({ prefix, timelines });
  const body = (prefixes: unknown[], resource = '73') => ({
    status: 'ok',
    data: { resource, query_starttime: starttime, query_endtime: endtime, prefixes },
  });
  const query = { asn: 'AS73', include_prefixes: true };

  it('orders distinct numeric networks at query end and pages one normalized ASN', async () => {
    vi.useFakeTimers();
    http = upstream({
      routing: () =>
        Response.json(
          body([
            row('2001:db8:10::/48'),
            row('2001:db8:2::/48'),
            row('10.0.0.0/8'),
            row('2.0.0.0/16'),
            row('2.0.0.0/8'),
            row('2.0.0.0/8'),
            row('1.1.1.0/24', [withdrawn]),
            row('1.0.0.0/8', [withdrawn, { starttime: '2026-12-24T16:00:00', endtime }]),
          ]),
        ),
    });
    const first = await runToolContract(whoisLookupAsn, {
      ...query,
      asn: ' as +0073 ',
      prefix_limit: 3,
      include_contacts: true,
    });
    expect(first.structuredContent).toMatchObject({
      asn: 'AS73',
      contacts: [],
      announced: {
        prefixes: ['1.0.0.0/8', '2.0.0.0/8', '2.0.0.0/16'],
        status: 'found',
        total: 6,
        next_offset: 3,
        observed_at: endtime,
      },
    });
    expect(http.calls.at(-1)?.request.url).toBe(
      'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS73',
    );
    for (const text of [
      endtime,
      'prefix_offset:** 3',
      'Total:** 6',
      '1.0.0.0/8',
      '2.0.0.0/16',
      'separate from registry ownership',
    ])
      expect(textOf(first)).toContain(text);
    const last = await runToolContract(whoisLookupAsn, {
      ...query,
      prefix_offset: 3,
      prefix_limit: 3,
    });
    expect(last.structuredContent).toHaveProperty('announced.prefixes', [
      '10.0.0.0/8',
      '2001:db8:2::/48',
      '2001:db8:10::/48',
    ]);
    expect(last.structuredContent).not.toHaveProperty('announced.next_offset');
    const past = await runToolContract(whoisLookupAsn, { ...query, prefix_offset: 7 });
    expect(past.structuredContent).toMatchObject({
      announced: { status: 'found', total: 6, prefixes: [] },
    });
    expect(textOf(past)).toContain('None on this page');
    expect(http.calls).toHaveLength(5);
    vi.advanceTimersByTime(8 * 3600000);
    await runToolContract(whoisLookupAsn, query);
    expect(http.calls).toHaveLength(7);
  });

  it('serves full default, maximum and clamped pages', async () => {
    const rows = Array.from({ length: 10001 }, (_, i) => row(`10.${i >> 8}.${i % 256}.0/24`));
    http = upstream({ routing: () => Response.json(body(rows)) });
    const first = await runToolContract(whoisLookupAsn, query);
    expect(first.structuredContent).toHaveProperty('announced.next_offset', 100);
    for (const prefix_limit of [10000, 10001]) {
      const page = await runToolContract(whoisLookupAsn, { ...query, prefix_limit });
      expect(page.structuredContent).toHaveProperty('announced.prefixes.length', 10000);
      expect(page.structuredContent).toHaveProperty('announced.next_offset', 10000);
      expect(textOf(page)).toContain('10.39.15.0/24');
      expect(textOf(page).includes('reduced')).toBe(prefix_limit > 10000);
      if (prefix_limit > 10000)
        expect(page.structuredContent).toHaveProperty(
          'announced.notice',
          expect.stringContaining('10000'),
        );
      else expect(page.structuredContent).not.toHaveProperty('announced.notice');
    }
  });

  it.each([
    { prefix_limit: 0 },
    { prefix_limit: 1.2 },
    { prefix_offset: -1 },
    { prefix_offset: 0.5 },
  ])('rejects %j before dispatch', async (fields) => {
    http = upstream();
    const result = await runToolContract(whoisLookupAsn, { ...query, ...fields });
    expect(result.structuredContent).toHaveProperty('error.data.reason', 'invalid_arguments');
    expect(http.calls).toHaveLength(0);
  });
  it('distinguishes a successful empty inventory from no request', async () => {
    http = upstream({ routing: () => Response.json(body([row('1.0.0.0/8', [withdrawn])])) });
    const off = await runToolContract(whoisLookupAsn, { asn: '73', include_prefixes: false });
    expect(off.structuredContent).not.toHaveProperty('announced');
    expect(http.calls).toHaveLength(2);
    const result = await runToolContract(whoisLookupAsn, query);
    expect(result.structuredContent).toMatchObject({
      announced: { prefixes: [], total: 0, status: 'not_found' },
    });
    expect(textOf(result)).toContain('Total:** 0');
  });
  it.each([
    null,
    { status: 'error' },
    body([], '74'),
    body([row('bad')]),
    body([row('8.8.8.8/8')]),
    body([row('8.8.8.8/32', [])]),
    body([row('8.8.8.8/32', [{ starttime: endtime, endtime: starttime }])]),
  ])('keeps failures unknown and uncached for %j', async (invalid) => {
    let attempts = 0;
    http = upstream({ routing: () => Response.json(++attempts === 1 ? invalid : body([])) });
    const failed = await runToolContract(whoisLookupAsn, query);
    expect(failed.structuredContent).toMatchObject({
      name: 'EXAMPLE',
      announced: { total: null, status: 'failed', source_error: expect.any(String) },
    });
    expect(textOf(failed)).toContain('Total:** Unknown');
    expect(textOf(failed)).toContain('Routing error');
    const next = await runToolContract(whoisLookupAsn, query);
    expect(next.structuredContent).toHaveProperty('announced.total', 0);
  });
  it('does not start routing after a registry miss', async () => {
    http = upstream({ rdap: () => new Response(null, { status: 404 }) });
    const result = await runToolContract(whoisLookupAsn, query);
    expect(result.structuredContent).toHaveProperty('error.data.reason', 'asn_not_found');
    expect(http.calls).toHaveLength(2);
  });
});
