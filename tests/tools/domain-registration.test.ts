/**
 * @fileoverview Registration evidence through the actual HTTP and MCP contracts.
 * @module tests/tools/domain-registration.test
 */
import { createHash } from 'node:crypto';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { createFetchMock, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, expect, it, vi } from 'vitest';
import { whoisCheckAvailability } from '@/mcp-server/tools/definitions/whois-check-availability.tool.js';
import { whoisGetDossier } from '@/mcp-server/tools/definitions/whois-get-dossier.tool.js';
import { whoisLookupAsn } from '@/mcp-server/tools/definitions/whois-lookup-asn.tool.js';
import { whoisLookupDomain } from '@/mcp-server/tools/definitions/whois-lookup-domain.tool.js';
import { whoisLookupIp } from '@/mcp-server/tools/definitions/whois-lookup-ip.tool.js';
import * as doh from '@/services/doh/doh-service.js';
import * as rdap from '@/services/rdap/rdap-service.js';
import { textOf, upstream } from '../helpers/upstream.js';

let http: ReturnType<typeof createFetchMock>;
afterEach(() => {
  http?.restore();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const listUrl = 'https://data.iana.org/TLD/tlds-alpha-by-domain.txt';
const bootstrap = 'https://data.iana.org/rdap/dns.json';
const root =
  '# Version 2026122700, Last Updated Sun Dec 27 07:07:02 2026 UTC\nAAA\nCOM\nJP\nXN--P1AI\nZW\n';
const checksum = createHash('md5').update(root).digest('hex');

it('keeps an ordinary registry status on the exact record', async () => {
  http = upstream({ rdap: () => Response.json({ ldhName: 'example.com', status: ['locked'] }) });
  const result = await runToolContract(whoisLookupDomain, { domain: 'example.com' });
  expect(result.structuredContent).toMatchObject({ status: ['locked'] });
  expect(textOf(result)).toContain('locked');
  expect(http.calls).toHaveLength(2);
});

it('reports a TLD absent from the public root (#50)', async () => {
  directory(
    () => new Response(root),
    () => Response.json(jp),
  );
  const result = await runToolContract(whoisLookupDomain, { domain: 'github.con' });
  expect(result.structuredContent).toMatchObject({ error: { data: { reason: 'tld_not_found' } } });
  expect(textOf(result)).toContain('public DNS root');
});

it('keeps a registry quota refusal out of the retry loop (#51)', async () => {
  vi.useFakeTimers();
  http = upstream({
    rdap: () => new Response('Number of allowed queries exceeded.', { status: 403 }),
  });
  const pending = runToolContract(whoisLookupDomain, { domain: 'example.com' });
  await vi.runAllTimersAsync();
  const result = await pending;
  expect(http.calls).toHaveLength(2);
  expect(result.structuredContent).toMatchObject({
    error: {
      code: JsonRpcErrorCode.RateLimited,
      data: { reason: 'registry_rate_limited', recovery: { hint: expect.stringMatching(/wait/i) } },
    },
  });
  expect(textOf(result)).toMatch(/wait/i);
  expect(JSON.stringify(result)).not.toContain('Number of allowed');
});

it('returns deletion and restoration statuses without changing presence (#54)', async () => {
  http = upstream({
    rdap: () =>
      Response.json({ ldhName: 'example.com', status: ['pending delete', 'pending restore'] }),
  });
  const result = await runToolContract(whoisCheckAvailability, { domain: 'example.com' });
  expect(result.structuredContent).toMatchObject({
    available: false,
    registration_status: 'registered',
    status: ['pending delete', 'pending restore'],
  });
  expect(textOf(result)).toContain('pending delete, pending restore');
  expect(http.calls).toHaveLength(2);
});

const jp = {
  objectClassName: 'domain',
  ldhName: 'JP',
  entities: [
    { roles: ['technical'], vcardArray: ['vcard', [['fn', {}, 'text', 'Other']]] },
    {
      roles: ['registrant'],
      vcardArray: ['vcard', [['fn', {}, 'text', 'Japan Registry Services Co., Ltd.']]],
    },
  ],
  links: [
    { rel: 'self', href: 'https://rdap.iana.org/domain/jp' },
    { rel: 'related', title: 'Registration URL', href: 'https://jprs.jp/' },
  ],
};

function directory(body: () => Response, details: () => Response, tld = 'jp') {
  vi.spyOn(doh, 'getDohService').mockReturnValue(new doh.DohService());
  vi.spyOn(rdap, 'getRdapService').mockReturnValue(new rdap.RdapService());
  http = createFetchMock([
    { match: /^https:\/\/cloudflare-dns\.com\//, respond: () => Response.json({ Status: 0 }) },
    { match: bootstrap, respond: Response.json({ services: [] }) },
    { match: listUrl, respond: body },
    { match: `${listUrl}.md5`, respond: new Response(`${checksum}  tlds-alpha-by-domain.txt\n`) },
    { match: `https://rdap.iana.org/domain/${tld}`, respond: details },
  ]);
  http.install();
}

it('shares cold operator loads across tools and expires the directory at 24h', async () => {
  vi.useFakeTimers();
  const start = Date.now();
  directory(
    () => new Response(root),
    () => Response.json(jp),
  );
  const [lookup, availability] = await Promise.all([
    runToolContract(whoisLookupDomain, { domain: 'example.JP' }),
    runToolContract(whoisCheckAvailability, { domain: 'google.jp' }),
  ]);
  const note = 'Registry for .jp: Japan Registry Services Co., Ltd. (https://jprs.jp/).';
  expect(lookup.structuredContent).toMatchObject({
    error: {
      data: { reason: 'rdap_no_coverage', recovery: { hint: expect.stringContaining(note) } },
    },
  });
  expect(textOf(lookup)).toContain('whois_get_dns');
  expect(textOf(lookup)).toContain(note);
  expect(availability.structuredContent).toMatchObject({
    registration_status: 'unknown',
    available: null,
    rdap_coverage: false,
    coverage_note: note,
  });
  expect(availability.structuredContent).not.toHaveProperty('status');
  expect(textOf(availability)).toContain(note);
  vi.setSystemTime(start + 86_399_999);
  await runToolContract(whoisLookupDomain, { domain: 'other.jp' });
  expect(http.calls).toHaveLength(4);
  vi.setSystemTime(start + 86_400_000);
  await runToolContract(whoisLookupDomain, { domain: 'other.jp' });
  expect(http.calls).toHaveLength(8);
});

it('does not turn partial root data into a cached TLD absence', async () => {
  let n = 0;
  directory(
    () => new Response(n++ === 0 ? root.slice(0, root.indexOf('JP')) : root),
    () => Response.json(jp),
  );
  const first = await runToolContract(whoisLookupDomain, { domain: 'google.jp' });
  expect(first.structuredContent).toMatchObject({
    error: { data: { reason: 'rdap_no_coverage' } },
  });
  expect(textOf(first)).not.toContain('jprs.jp');
  expect(http.calls).toHaveLength(3);
  expect(textOf(await runToolContract(whoisLookupDomain, { domain: 'google.jp' }))).toContain(
    'jprs.jp',
  );
  expect(http.calls).toHaveLength(6);
});

it.each([
  { ...jp, ldhName: 'com' },
  { ...jp, errorCode: 404 },
  { ...jp, objectClassName: 'entity' },
  {
    ...jp,
    links: [{ rel: 'related', title: 'Registration URL', href: 'https://user:pass@bad.test/' }],
  },
  { ...jp, entities: [] },
])('never caches or discloses an invalid operator response', async (record) => {
  let n = 0;
  directory(
    () => new Response(root),
    () => Response.json(n++ === 0 ? record : jp),
  );
  const first = await runToolContract(whoisCheckAvailability, { domain: 'google.jp' });
  expect(first.structuredContent).toMatchObject({
    registration_status: 'unknown',
    rdap_coverage: false,
  });
  expect(first.structuredContent).not.toHaveProperty('coverage_note');
  expect(textOf(first)).not.toContain('bad.test');
  expect(textOf(await runToolContract(whoisCheckAvailability, { domain: 'google.jp' }))).toContain(
    'jprs.jp',
  );
  expect(http.calls).toHaveLength(5);
});

it('looks up a listed internationalized suffix by A-label', async () => {
  directory(
    () => new Response(root),
    () => Response.json({ ...jp, ldhName: 'xn--p1ai' }),
    'xn--p1ai',
  );
  const result = await runToolContract(whoisCheckAvailability, { domain: 'example.рф' });
  expect(textOf(result)).toContain('Registry for .xn--p1ai');
  expect(http.calls.at(-1)?.request.url).toBe('https://rdap.iana.org/domain/xn--p1ai');
});

it('propagates cancellation during optional coverage lookup', async () => {
  const controller = new AbortController();
  directory(
    () => new Response(root),
    () => {
      controller.abort();
      return Response.json(jp);
    },
  );
  const result = await runToolContract(
    whoisLookupDomain,
    { domain: 'google.jp' },
    { context: { signal: controller.signal } },
  );
  expect(result.structuredContent).toMatchObject({
    error: { code: JsonRpcErrorCode.RequestCancelled },
  });
});

it.each([
  ['co', 'https://rdap.registry.co/co'],
  ['de', 'https://rdap.denic.de'],
  ['ch', 'https://rdap.nic.ch'],
  ['li', 'https://rdap.nic.ch'],
  ['gl', 'https://rdap.centralnic.com/gl'],
  ...['af', 'aw', 'ci', 'ga', 'ki', 'kn', 'mz', 'sb', 'so', 'td'].map((tld) => [
    tld,
    `https://rdap.nic.${tld}`,
  ]),
])('uses the verified .%s route for matches and HTTP misses', async (tld, base) => {
  vi.spyOn(rdap, 'getRdapService').mockReturnValue(new rdap.RdapService());
  const domain = `example.${tld}`;
  const missing = `missing.${tld}`;
  http = createFetchMock([
    { match: bootstrap, respond: Response.json({ services: [] }) },
    { match: `${base}/domain/${domain}`, respond: Response.json({ ldhName: domain }) },
    {
      match: `${base}/domain/${missing}`,
      respond:
        tld === 'aw'
          ? Response.json({ ldhName: missing }, { status: 404 })
          : new Response(null, { status: 404 }),
    },
  ]);
  http.install();
  const lookup = await runToolContract(whoisLookupDomain, { domain });
  expect(lookup.structuredContent).toMatchObject({
    rdap_route: 'registry',
    rdap_coverage: true,
    domain,
  });
  expect(textOf(lookup)).toContain('RDAP Route:** registry');
  const result = await runToolContract(whoisCheckAvailability, { domain: missing });
  expect(result.structuredContent).toMatchObject({
    rdap_route: 'registry',
    available: null,
    registration_status: 'not_found',
  });
  expect(result.structuredContent).not.toHaveProperty('status');
  expect(textOf(result)).toContain('RDAP Route:** registry');
  const miss = await runToolContract(whoisLookupDomain, { domain: missing });
  expect(miss.structuredContent).toMatchObject({
    error: { data: { reason: 'domain_not_found', rdap_route: 'registry' } },
  });
  expect(textOf(miss)).toContain('RDAP route: registry');
  expect(http.calls).toHaveLength(4);
});

it('prefers an IANA suffix over the TLD, and the TLD over a directory entry', async () => {
  vi.spyOn(rdap, 'getRdapService').mockReturnValue(new rdap.RdapService());
  http = createFetchMock([
    {
      match: bootstrap,
      respond: Response.json({
        services: [
          [['de'], ['https://base.test/']],
          [['co.de'], ['https://specific.test/']],
        ],
      }),
    },
    {
      match: 'https://specific.test/domain/example.co.de',
      respond: Response.json({ ldhName: 'example.co.de' }),
    },
    { match: 'https://base.test/domain/example.de', respond: new Response(null, { status: 404 }) },
  ]);
  http.install();
  const found = await runToolContract(whoisLookupDomain, { domain: 'example.co.de' });
  expect(found.structuredContent).toMatchObject({ rdap_route: 'iana' });
  expect(textOf(found)).toContain('RDAP Route:** iana');
  const missing = await runToolContract(whoisCheckAvailability, { domain: 'example.de' });
  expect(missing.structuredContent).toMatchObject({
    rdap_route: 'iana',
    registration_status: 'not_found',
  });
  expect(http.calls).toHaveLength(3);
});

it.each([
  ['2023-03-11T14:00:00.000009123456Z', '2023-03-11T14:00:00.001Z'],
  ['2023-03-11T14:00:00.000001Z', '2023-03-11T12:00:00.000009-02:00'],
  ['2023-03-11T14:00:00.123456789123Z', '2023-03-11T14:00:00.123456789124Z'],
  ['2023-03-11T14:00:00.10001Z', '2023-03-11T14:00:00.11Z'],
  ['2023-03-11T15:00:00.999+01:00', '2023-03-11T14:00:01Z'],
])('preserves full precision when choosing the transfer after %s', async (earlier, later) => {
  http = upstream({
    rdap: () =>
      Response.json({
        ldhName: 'example.com',
        events: [earlier, later, earlier].map((eventDate) => ({
          eventAction: 'transfer',
          eventDate,
        })),
      }),
  });
  for (const tool of [whoisLookupDomain, whoisGetDossier]) {
    const result = await runToolContract(tool, { domain: 'example.com' });
    expect(result.structuredContent).toHaveProperty('transfer_date', later);
    expect(textOf(result)).toContain(later);
    expect(textOf(result)).not.toContain(earlier);
  }
});

it('uses only the latest valid registry transfer and keeps address components together', async () => {
  http = upstream({
    rdap: () =>
      Response.json({
        ldhName: 'example.com',
        entities: [
          {
            roles: ['registrant'],
            events: [{ eventAction: 'transfer', eventDate: '2025-01-01T00:00:00Z' }],
            vcardArray: [
              'vcard',
              [
                ['fn', {}, 'text', 'REDACTED'],
                ['adr', { cc: 'CA' }, 'text', ['', '', '', '', 'REDACTED FOR PRIVACY', '', '']],
                ['adr', { cc: 'US' }, 'text', ['', '', '', '', 'WA', '', '']],
              ],
            ],
          },
        ],
        events: [
          { eventAction: 'transfer', eventDate: '2023-01-01T12:00:00Z' },
          { eventAction: 'transfer', eventDate: '2023-01-01T11:30:00-02:00' },
          { eventAction: 'transfer', eventDate: '2023-01-01T15:00:00+03:00' },
          { eventAction: 'transfer', eventDate: '2026-02-31T00:00:00Z' },
          { eventAction: 'transfer' },
        ],
      }),
  });
  const result = await runToolContract(whoisLookupDomain, { domain: 'example.com' });
  expect(result.structuredContent).toMatchObject({
    registrant_country: 'CA',
    registrant_redacted: true,
    transfer_date: '2023-01-01T11:30:00-02:00',
  });
  expect(result.structuredContent).not.toHaveProperty('registrant_region');
  expect(textOf(result)).toContain('Registry Transfer:** 2023-01-01T11:30:00-02:00');
  expect(textOf(result)).not.toContain('WA');
  const availability = await runToolContract(whoisCheckAvailability, { domain: 'example.com' });
  for (const key of ['status', 'transfer_date', 'registrant_country', 'registrant_region'])
    expect(availability.structuredContent).not.toHaveProperty(key);
  expect(http.calls).toHaveLength(3);
});

it.each(['example.jp', 'example.con'])(
  'keeps no-coverage registration unknown in dossier and availability for %s',
  async (domain) => {
    directory(
      () => new Response(root),
      () => Response.json(jp),
    );
    const note = domain.endsWith('.jp')
      ? 'Japan Registry Services Co., Ltd.'
      : '.con is not listed in the public DNS root';
    const dossier = await runToolContract(whoisGetDossier, { domain });
    expect(dossier.structuredContent).toMatchObject({
      registered: null,
      rdap_coverage: false,
      coverage_note: expect.stringContaining(note),
    });
    expect(textOf(dossier)).toContain(note);
    const availability = await runToolContract(whoisCheckAvailability, { domain });
    expect(availability.structuredContent).toMatchObject({
      registration_status: 'unknown',
      available: null,
      rdap_coverage: false,
      coverage_note: expect.stringContaining(note),
    });
    expect(textOf(availability)).toContain(note);
    expect(
      http.calls.filter((c) => new URL(c.request.url).hostname === 'rdap.iana.org'),
    ).toHaveLength(domain.endsWith('.jp') ? 1 : 0);
  },
);

it.each([true, false])(
  'keeps the route on a parent query after an exact registry 404 (found: %s)',
  async (found) => {
    vi.spyOn(doh, 'getDohService').mockReturnValue(new doh.DohService());
    vi.spyOn(rdap, 'getRdapService').mockReturnValue(new rdap.RdapService());
    http = createFetchMock([
      { match: /^https:\/\/cloudflare-dns\.com\//, respond: () => Response.json({ Status: 0 }) },
      { match: bootstrap, respond: Response.json({ services: [] }) },
      {
        match: 'https://rdap.denic.de/domain/www.example.de',
        respond: new Response(null, { status: 404 }),
      },
      {
        match: 'https://rdap.denic.de/domain/example.de',
        respond: found
          ? Response.json({
              ldhName: 'example.de',
              events: [{ eventAction: 'transfer', eventDate: '2020-11-01T05:00:00Z' }],
            })
          : new Response(null, { status: 404 }),
      },
    ]);
    http.install();
    const dossier = await runToolContract(whoisGetDossier, { domain: 'www.example.de' });
    expect(dossier.structuredContent).toMatchObject({
      domain: 'www.example.de',
      registration_domain: 'example.de',
      registered: found,
      rdap_route: 'registry',
    });
    expect(textOf(dossier)).toContain('RDAP Route:** registry');
    if (found) {
      expect(dossier.structuredContent).toHaveProperty('transfer_date', '2020-11-01T05:00:00Z');
      expect(textOf(dossier)).toContain('Registry Transfer:** 2020-11-01T05:00:00Z');
    } else expect(dossier.structuredContent).not.toHaveProperty('transfer_date');
  },
);

it('preserves HTTP 425 during bootstrap without suggesting a timeout', async () => {
  const mock = createFetchMock([
    { match: () => true, respond: () => new Response(null, { status: 425 }) },
  ]);
  vi.spyOn(rdap, 'getRdapService').mockReturnValue(new rdap.RdapService());
  http = mock;
  mock.install();
  const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8' });
  expect(result.structuredContent).toHaveProperty('error.data.status', 425);
  expect(textOf(result)).toContain('Too Early');
  expect(textOf(result)).not.toContain('did not answer in time');
});

it.each([400, 403, 404, 425, 501, 200])(
  'does not repeat terminal HTTP %i or malformed success',
  async (status) => {
    vi.useFakeTimers();
    http = upstream({
      rdap: () => new Response('Unrelated permission refusal, do not disclose.', { status }),
    });
    const pending = runToolContract(whoisLookupDomain, { domain: 'example.com' });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(result.isError).toBe(true);
    if (status === 403)
      expect(result.structuredContent).toMatchObject({
        error: { code: JsonRpcErrorCode.Forbidden },
      });
    expect(JSON.stringify(result)).not.toContain('do not disclose');
    if (status === 425) {
      expect(result.structuredContent).toHaveProperty(
        'error.data.recovery.hint',
        expect.stringContaining('Too Early'),
      );
      expect(textOf(result)).not.toContain('did not answer in time');
    } else expect(textOf(result)).not.toContain('Too Early');
    expect(http.calls).toHaveLength(2);
  },
);

it.each([408, 429, 500, 502, 503, 504])(
  'honors Retry-After on transient HTTP %i',
  async (status) => {
    vi.useFakeTimers();
    let n = 0;
    http = upstream({
      rdap: () =>
        n++ === 0
          ? new Response(null, { status, headers: { 'retry-after': '2' } })
          : Response.json({ ldhName: 'example.com' }),
    });
    const pending = runToolContract(whoisLookupDomain, { domain: 'example.com' });
    await vi.advanceTimersByTimeAsync(1999);
    expect(http.calls).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1);
    expect((await pending).structuredContent).toMatchObject({ domain: 'example.com' });
    expect(http.calls).toHaveLength(3);
  },
);

it('propagates cancellation during retry backoff without another request', async () => {
  vi.useFakeTimers();
  const controller = new AbortController();
  http = upstream({
    rdap: () => new Response(null, { status: 429, headers: { 'retry-after': '5' } }),
  });
  const pending = runToolContract(
    whoisLookupDomain,
    { domain: 'example.com' },
    { context: { signal: controller.signal } },
  );
  await vi.advanceTimersByTimeAsync(1);
  controller.abort();
  await vi.runAllTimersAsync();
  expect((await pending).structuredContent).toMatchObject({
    error: { code: JsonRpcErrorCode.RequestCancelled },
  });
  expect(http.calls).toHaveLength(2);
});

it('preserves the quota hint across primary lookups and a partial dossier', async () => {
  http = upstream({
    rdap: () =>
      Response.json(
        { description: ['Number of allowed queries exceeded.'], private: 'do not disclose' },
        { status: 403, headers: { 'retry-after': '5' } },
      ),
  });
  for (const result of [
    await runToolContract(whoisCheckAvailability, { domain: 'example.com' }),
    await runToolContract(whoisLookupIp, { ip: '8.8.8.8' }),
    await runToolContract(whoisLookupAsn, { asn: '15169' }),
  ]) {
    expect(result.structuredContent).toMatchObject({
      error: {
        code: JsonRpcErrorCode.RateLimited,
        data: {
          reason: 'registry_rate_limited',
          retryAfter: 5,
          recovery: { hint: expect.stringMatching(/wait/i) },
        },
      },
    });
    expect(textOf(result)).toMatch(/wait/i);
    expect(JSON.stringify(result)).not.toContain('do not disclose');
  }
  const dossier = await runToolContract(whoisGetDossier, { domain: 'www.example.com' });
  expect(dossier.structuredContent).toMatchObject({
    registered: null,
    rdap_coverage: null,
    rdap_route: 'iana',
    rdap_source_error: expect.stringMatching(/wait/i),
  });
  expect(dossier.structuredContent).not.toHaveProperty('registration_domain');
  expect(textOf(dossier)).toContain('RDAP Route:** iana');
  expect(textOf(dossier)).toMatch(/wait/i);
  expect(http.calls.filter((c) => new URL(c.request.url).hostname === 'rdap.test')).toHaveLength(4);
});
