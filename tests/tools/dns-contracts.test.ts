/**
 * @fileoverview DNS address dispatch, partial answers and independent DMARC discovery.
 * @module tests/tools/dns-contracts.test
 */
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { whoisCheckAvailability } from '@/mcp-server/tools/definitions/whois-check-availability.tool.js';
import { whoisGetDns } from '@/mcp-server/tools/definitions/whois-get-dns.tool.js';
import { whoisGetDossier } from '@/mcp-server/tools/definitions/whois-get-dossier.tool.js';
import { whoisLookupDomain } from '@/mcp-server/tools/definitions/whois-lookup-domain.tool.js';
import { textOf, upstream } from '../helpers/upstream.js';

let http: ReturnType<typeof upstream>;
afterEach(() => {
  http.restore();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const domain = 'www.example.com';
const exact = '_dmarc.www.example.com';
const parent = '_dmarc.example.com';
const validation = () => Response.json({ Status: 2, Comment: 'EDE(9): DNSKEY Missing' });
const txt = (name: string, data: string) => ({ name, data, type: 16, TTL: 60 });
function dnsNames() {
  return http.calls.flatMap(({ request }) => new URL(request.url).searchParams.getAll('name'));
}
function dmarcNames() {
  return dnsNames().filter((name) => name.startsWith('_dmarc.'));
}

describe('IPv4 dispatch (#49)', () => {
  it.each([
    '1.1.1.1.in-addr.arpa',
    '8.8.8.8.example.com',
    '123.com',
    '127.1',
    '08.8.8.8',
    '256.8.8.8',
  ])('keeps %s as a DNS name', async (owner) => {
    http = upstream();
    const r = await runToolContract(whoisGetDns, { domain: owner, types: ['PTR'] });
    expect(dnsNames()).toEqual([owner]);
    expect(r.structuredContent).toMatchObject({ domain: owner });
  });
  it.each(['1.2.3.4', '１。２。３。４.'])('reverses %s once for PTR alone', async (address) => {
    http = upstream();
    const r = await runToolContract(whoisGetDns, { domain: address, types: ['PTR', 'PTR'] });
    expect(dnsNames()).toEqual(['4.3.2.1.in-addr.arpa']);
    expect(r.structuredContent).toMatchObject({ domain: '4.3.2.1.in-addr.arpa' });
    expect(textOf(r)).toContain('4.3.2.1.in-addr.arpa');
  });
  it('rejects address misuse with actionable recovery before fetch', async () => {
    http = upstream();
    for (const tool of [whoisLookupDomain, whoisGetDossier, whoisCheckAvailability, whoisGetDns]) {
      const result = await runToolContract(tool, { domain: '１。２。３。４' });
      expect(result.structuredContent).toMatchObject({
        error: { code: -32602, data: { reason: 'invalid_arguments' } },
      });
      expect(textOf(result)).toContain('whois_lookup_ip');
      expect(textOf(result)).toContain('4.3.2.1.in-addr.arpa');
    }
    const mixed = await runToolContract(whoisGetDns, { domain: '1.2.3.4.', types: ['PTR', 'MX'] });
    expect(mixed.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_arguments' } },
    });
    expect(http.calls).toHaveLength(0);
  });
});

describe('partial DNS (#48, #55)', () => {
  it('points to DS alone on total validation failure', async () => {
    http = upstream({ dns: validation });
    const r = await runToolContract(whoisGetDns, { domain, types: ['DNSKEY'] });
    expect(r.structuredContent).toMatchObject({
      error: {
        data: { retryable: false, recovery: { hint: expect.stringContaining('DS alone') } },
      },
    });
    expect(textOf(r)).toMatch(/DS alone.*DNSKEY may.*dnssec_signed/);
  });
  it('keeps DS and orders failures by request, not completion', async () => {
    const release = Promise.withResolvers<void>();
    http = upstream({
      dns: async (type) => {
        if (type === 'DNSKEY') await release.promise;
        if (type === 'CAA') {
          release.resolve();
          return new Response(null, { status: 403 });
        }
        if (type === 'DS')
          return Response.json({
            Status: 0,
            AD: true,
            Answer: [{ type: 43, name: domain, data: '42069 13 2 deadbeef', TTL: 60 }],
          });
        return validation();
      },
    });
    const r = await runToolContract(whoisGetDns, {
      domain,
      types: ['DNSKEY', 'DS', 'CAA', 'DNSKEY'],
    });
    expect(r.structuredContent).toMatchObject({
      source: 'cloudflare',
      records: [{ type: 'DS' }],
      query_sources: [{ type: 'DS', dnssec_validated: true }],
      failed_queries: [
        {
          name: domain,
          type: 'DNSKEY',
          resolver: 'nextdns',
          retryable: false,
          status: 2,
          truncated: false,
          extended_errors: [
            { resolver: 'cloudflare', code: 9 },
            { resolver: 'nextdns', code: 9 },
          ],
        },
        { type: 'CAA', resolver: 'nextdns', retryable: false },
      ],
    });
    expect(r.structuredContent).not.toHaveProperty('failed_queries.1.status');
    expect(http.calls).toHaveLength(4);
    for (const value of [
      '42069 13 2 deadbeef',
      'DNSKEY',
      'CAA',
      '403',
      'cloudflare EDE(9)',
      'nextdns EDE(9)',
    ])
      expect(textOf(r)).toContain(value);
  });
  it.each([0, 3])('treats empty status %i as answered beside a truncated reply', async (Status) => {
    vi.useFakeTimers();
    http = upstream({
      dns: (type) =>
        type === 'CAA'
          ? Response.json({ Status })
          : Response.json({ Status: 0, TC: true, Answer: [txt(domain, 'partial')] }),
    });
    const pending = runToolContract(whoisGetDns, { domain, types: ['TXT', 'CAA'] });
    await vi.runAllTimersAsync();
    const r = await pending;
    expect(r.structuredContent).toMatchObject({
      source: 'nextdns',
      nxdomain: Status === 3,
      records: [],
      query_sources: [{ type: 'CAA' }],
      failed_queries: [{ type: 'TXT', truncated: true, retryable: true }],
    });
    expect(textOf(r)).not.toContain('No records found for the requested types');
    expect(textOf(r)).not.toContain('partial');
    expect(textOf(r)).toContain('truncated');
  });
  it.each([true, false])(
    'retains available dossier data with failed MX and NS (RDAP succeeds %s)',
    async (ok) => {
      http = upstream({
        rdap: () => Response.json({ ldhName: ok ? domain : 'wrong.com' }),
        dns: (type) =>
          type === 'A'
            ? Response.json({
                Status: 0,
                Answer: [{ type: 1, name: domain, data: '192.0.2.1', TTL: 60 }],
              })
            : type === 'TXT'
              ? Response.json({ Status: 0 })
              : validation(),
      });
      const r = await runToolContract(whoisGetDossier, { domain });
      expect(r.structuredContent).toMatchObject({
        registered: ok ? true : null,
        dns_nxdomain: false,
        a_records: ['192.0.2.1'],
        record_owners: { A: [domain] },
        mx_provider: null,
        ns_provider: null,
        dns_failed_queries: [{ type: 'MX' }, { type: 'NS' }],
      });
      expect(r.structuredContent).not.toHaveProperty('dns_source_error');
      expect(textOf(r)).toContain('192.0.2.1');
      expect(textOf(r)).toContain('DNSKEY Missing');
    },
  );
});

describe('DMARC evidence (#61)', () => {
  it.each(['cycle', 'conflict'])('does not treat an alias %s as absence', async (mode) => {
    http = upstream({
      dns: (_, url) =>
        url.searchParams.get('name') === exact
          ? Response.json({
              Status: 0,
              Answer: [
                { type: 5, name: exact, data: 'edge.example.', TTL: 30 },
                {
                  type: 5,
                  name: mode === 'cycle' ? 'edge.example' : exact,
                  data: mode === 'cycle' ? exact : 'alternate.example.',
                  TTL: 30,
                },
              ],
            })
          : Response.json({ Status: 0 }),
    });
    const result = await runToolContract(whoisGetDossier, { domain });
    expect(result.structuredContent).toMatchObject({
      dns_failed_queries: [{ name: exact, type: 'TXT', resolver: 'cloudflare' }],
    });
    expect(result.structuredContent).not.toHaveProperty('dmarc_records');
    expect(textOf(result)).toContain('CNAME');
    expect(dmarcNames()).toEqual([exact]);
  });
  it('does not let a successful auxiliary query rescue both failed legs', async () => {
    http = upstream({
      rdap: () => Response.json({ ldhName: 'wrong.com' }),
      dns: (_, url) =>
        url.searchParams.get('name') === exact
          ? Response.json({ Status: 0, Answer: [txt(exact, 'v=DMARC1')] })
          : validation(),
    });
    const result = await runToolContract(whoisGetDossier, { domain });
    expect(result.structuredContent).toMatchObject({
      error: { data: { reason: 'both_legs_failed' } },
    });
    expect(textOf(result)).toContain('DS alone');
  });
  it('stops before parent fallback when the caller cancels discovery', async () => {
    const controller = new AbortController();
    http = upstream({
      dns: (_, url) => {
        if (url.searchParams.get('name') === exact)
          controller.abort(new DOMException('Stop DMARC', 'AbortError'));
        return Response.json({ Status: 0 });
      },
    });
    const result = await runToolContract(
      whoisGetDossier,
      { domain },
      { context: { signal: controller.signal } },
    );
    expect(result.structuredContent).toMatchObject({ error: { code: -32011 } });
    expect(textOf(result)).toContain('Stop DMARC');
    expect(dmarcNames()).toEqual([exact]);
  });
  it('uses only reachable TXT matches, preserving chunks, duplicates and exact precedence', async () => {
    const data = '"V = DM" "ARC1 ;" "p=reject"';
    http = upstream({
      dns: (_, url) =>
        url.searchParams.get('name') === exact
          ? Response.json({
              Status: 0,
              Answer: [
                { type: 5, name: '_DMARC.WWW.example.com.', data: 'edge.example.', TTL: 30 },
                { type: 5, name: 'EDGE.EXAMPLE', data: 'final.example', TTL: 30 },
                txt('other.example', 'v=DMARC1'),
                txt('final.example.', data),
                txt('final.example.', data),
                txt('final.example', 'v=DMARC1'),
                txt('final.example', '"v=DMARC10;"'),
                txt('final.example', '"v=dmarc1;"'),
                txt('final.example', '"x=y;v=DMARC1;"'),
              ],
            })
          : Response.json({ Status: 0 }),
    });
    const r = await runToolContract(whoisGetDossier, { domain });
    expect(r.structuredContent).toMatchObject({
      dmarc_records: [data, data, 'v=DMARC1'],
      dmarc_domain: domain,
      aliases: [],
      txt_records: [],
      record_owners: { TXT: [] },
      dns_nxdomain: false,
    });
    expect(dmarcNames()).toEqual([exact]);
    expect(textOf(r).split(data)).toHaveLength(3);
    expect(textOf(r)).not.toContain('DMARC10');
  });
  it.each([0, 3])(
    'tries only the ICANN parent after exact status %i without matches',
    async (Status) => {
      http = upstream({
        dns: (_, url) =>
          url.searchParams.get('name') === parent
            ? Response.json({ Status: 0, Answer: [txt(parent, '"v=DMARC1;p=none"')] })
            : Response.json({ Status: url.searchParams.get('name') === exact ? Status : 0 }),
      });
      const r = await runToolContract(whoisGetDossier, { domain });
      expect(r.structuredContent).toMatchObject({
        dmarc_records: ['"v=DMARC1;p=none"'],
        dmarc_domain: 'example.com',
        dns_nxdomain: false,
      });
      expect(dmarcNames()).toEqual([exact, parent]);
      expect(textOf(r)).toContain('"v=DMARC1;p=none"');
    },
  );
  it.each([exact, parent])('isolates a failed TXT query at %s', async (name) => {
    http = upstream({
      dns: (_, url) =>
        url.searchParams.get('name') === name ? validation() : Response.json({ Status: 0 }),
    });
    const r = await runToolContract(whoisGetDossier, { domain });
    expect(r.structuredContent).toMatchObject({
      dns_failed_queries: [{ name, type: 'TXT', retryable: false }],
      dns_nxdomain: false,
    });
    for (const key of ['dmarc_domain', 'dmarc_records', 'dns_source_error'])
      expect(r.structuredContent).not.toHaveProperty(key);
    expect(dmarcNames()).toEqual(name === exact ? [exact, exact] : [exact, parent, parent]);
    expect(textOf(r)).toContain(name);
  });
  it('keeps absence distinct from failure and does not infer an unknown suffix', async () => {
    http = upstream();
    const r = await runToolContract(whoisGetDossier, { domain: 'www.example.invalid' });
    expect(r.structuredContent).toMatchObject({ dmarc_records: [] });
    expect(r.structuredContent).not.toHaveProperty('dmarc_domain');
    expect(dmarcNames()).toEqual(['_dmarc.www.example.invalid']);
  });
  it('never dispatches an oversized derived owner', async () => {
    http = upstream();
    const owner = 'a'.repeat(60);
    const name = [owner, owner, owner, owner, 'com'].join('.');
    const r = await runToolContract(whoisGetDossier, { domain: name });
    expect(r.structuredContent).toMatchObject({
      dns_failed_queries: [{ name: `_dmarc.${name}`, resolver: null, retryable: false }],
    });
    expect(r.structuredContent).not.toHaveProperty('dmarc_records');
    expect(dmarcNames()).toEqual([]);
  });
});
