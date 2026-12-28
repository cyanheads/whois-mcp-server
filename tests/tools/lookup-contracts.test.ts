/**
 * @fileoverview Real-service characterization and regression tests for lookup contracts.
 * @module tests/tools/lookup-contracts.test
 */

import { z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { whoisCheckAvailability } from '@/mcp-server/tools/definitions/whois-check-availability.tool.js';
import { whoisGetDns } from '@/mcp-server/tools/definitions/whois-get-dns.tool.js';
import { whoisGetDossier } from '@/mcp-server/tools/definitions/whois-get-dossier.tool.js';
import { whoisLookupAsn } from '@/mcp-server/tools/definitions/whois-lookup-asn.tool.js';
import { whoisLookupDomain } from '@/mcp-server/tools/definitions/whois-lookup-domain.tool.js';
import { whoisLookupIp } from '@/mcp-server/tools/definitions/whois-lookup-ip.tool.js';
import { validateIp } from '@/services/rdap/rdap-service.js';
import { textOf, upstream } from '../helpers/upstream.js';

let http: ReturnType<typeof upstream>;
afterEach(() => {
  http?.restore();
  vi.restoreAllMocks();
});

describe('serialized identifier grammar (#26)', () => {
  it('advertises extended DNS types while keeping the existing defaults (#39)', () => {
    const input = z.toJSONSchema(whoisGetDns.input);
    expect(input.properties?.types).toMatchObject({
      type: 'array',
      default: ['A', 'AAAA', 'MX', 'TXT', 'NS'],
      items: {
        enum: [
          'A',
          'AAAA',
          'MX',
          'TXT',
          'NS',
          'CNAME',
          'SOA',
          'CAA',
          'PTR',
          'SRV',
          'DS',
          'DNSKEY',
          'TLSA',
          'HTTPS',
        ],
      },
    });
  });

  it('rejects an unrepairable registrar boolean before dispatch', async () => {
    http = upstream();
    const result = await runToolContract(whoisLookupDomain, {
      domain: 'example.com',
      // @ts-expect-error Exercise an unrepairable wrong type at the framework boundary.
      include_registrar: 'maybe',
    });
    expect(result.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
    });
    expect(http.calls).toHaveLength(0);
  });
  it.each([
    [whoisLookupAsn, 'asn', 'AS+0015169', 'AS15169abc'],
    [whoisLookupIp, 'ip', '8.8.8.8/24', '8.8.8.8/24garbage'],
    [whoisLookupDomain, 'domain', 'example.com', 'notadomain'],
    [whoisCheckAvailability, 'domain', 'example.com', 'notadomain'],
    [whoisGetDossier, 'domain', 'example.com', 'notadomain'],
    [whoisGetDns, 'domain', '_dmarc.example.com.', 'notadomain'],
  ] as const)('advertises a useful %s identifier pattern', (definition, key, valid, invalid) => {
    const json = z.toJSONSchema(definition.input);
    const field = json.properties![key];
    expect(field).toMatchObject({ type: 'string', pattern: expect.any(String) });
    if (typeof field !== 'object' || typeof field.pattern !== 'string')
      throw new Error(`Missing serialized ${key} pattern`);
    const pattern = new RegExp(field.pattern);
    expect(pattern.test(valid)).toBe(true);
    expect(pattern.test(invalid)).toBe(false);
  });
  it.each(['\tas +0015169\n', `AS+${'0'.repeat(1000)}15169`, '4294967295'])(
    'retains accepted ASN %j',
    (asn) => {
      expect(whoisLookupAsn.input.safeParse({ asn }).success).toBe(true);
    },
  );
  it.each([`8.8.8.8/${'0'.repeat(1000)}24`, '2001:db8::192.0.2.1', '::ffff:8.8.8.8/128'])(
    'retains accepted IP %j',
    (ip) => {
      expect(whoisLookupIp.input.safeParse({ ip }).success).toBe(true);
      expect(validateIp(ip).valid).toBe(true);
    },
  );
});

describe('domain IDNA wiring (#40)', () => {
  it.each([whoisLookupDomain, whoisCheckAvailability, whoisGetDossier, whoisGetDns] as const)(
    'queries equivalent ASCII and Unicode names through %s',
    async (definition) => {
      const ascii = 'xn--e1afmkfd.xn--p1ai';
      http = upstream({
        dnsSuffixes: ['xn--p1ai'],
        rdap: () => Response.json({ ldhName: ascii.toUpperCase() }),
      });
      for (const domain of ['ПРИМЕР。РФ', ascii]) {
        const previousCalls = http.calls.length;
        const result = await runToolContract(definition, { domain });
        expect(result.isError).not.toBe(true);
        expect(result.structuredContent).toMatchObject({
          domain: ascii,
          unicode_domain: 'пример.рф',
        });
        expect(textOf(result)).toContain('**Unicode Display:** пример.рф');
        const names = http.calls.slice(previousCalls).flatMap(({ request }) => {
          const url = new URL(request.url);
          if (url.hostname === 'rdap.test') return [url.pathname.split('/').at(-1)];
          const queryName = url.searchParams.get('name');
          return queryName ? [queryName] : [];
        });
        expect(names.length).toBeGreaterThan(0);
        const expected = definition === whoisGetDossier ? [ascii, `_dmarc.${ascii}`] : [ascii];
        expect(new Set(names)).toEqual(new Set(expected));
      }
    },
  );

  it.each([whoisLookupDomain, whoisCheckAvailability, whoisGetDossier, whoisGetDns] as const)(
    'rejects malformed ACE before any request through %s',
    async (definition) => {
      http = upstream();
      const result = await runToolContract(definition, { domain: 'xn--a.com' });
      expect(result.structuredContent).toMatchObject({
        error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
      });
      expect(textOf(result)).toContain('domain');
      expect(http.calls).toHaveLength(0);
    },
  );
});

describe('lookup characterization', () => {
  it('offers DNS evidence for absent RDAP coverage (#37)', async () => {
    http = upstream({ coverage: false });
    const result = await runToolContract(whoisLookupDomain, { domain: 'example.jp' });
    const hint =
      'Use whois_get_dns for DNS evidence or whois_get_dossier for DNS with registration marked unknown. DNS answers cannot establish registration status.';
    expect(result.structuredContent).toMatchObject({
      error: {
        code: JsonRpcErrorCode.NotFound,
        data: { reason: 'rdap_no_coverage', recovery: { hint: expect.stringContaining(hint) } },
      },
    });
    expect(textOf(result)).toContain(hint);
    expect(http.calls.map(({ request }) => new URL(request.url).pathname).sort()).toEqual([
      '/TLD/tlds-alpha-by-domain.txt',
      '/TLD/tlds-alpha-by-domain.txt.md5',
      '/rdap/dns.json',
    ]);
  });
  it('suggests querying the ICANN parent after an exact miss without querying it (#35)', async () => {
    http = upstream({ rdap: () => new Response(null, { status: 404 }) });
    const result = await runToolContract(whoisLookupDomain, { domain: 'www.example.com' });
    expect(result.structuredContent).toMatchObject({
      error: {
        code: JsonRpcErrorCode.NotFound,
        data: {
          reason: 'domain_not_found',
          registrable_parent: 'example.com',
          recovery: { hint: expect.stringContaining('example.com') },
        },
      },
    });
    expect(textOf(result)).toContain('Query "example.com" with whois_lookup_domain');
    expect(http.calls.map(({ request }) => new URL(request.url).pathname)).toEqual([
      '/rdap/dns.json',
      '/domain/www.example.com',
    ]);
  });
  it.each(['15169', 'AS15169', 'as0015169', '+15169', 'AS 15169'])(
    'normalizes working ASN %s',
    async (asn) => {
      http = upstream();
      const result = await runToolContract(whoisLookupAsn, { asn });
      expect(result.isError).not.toBe(true);
      expect(result.structuredContent).toMatchObject({
        asn: 'AS15169',
        name: 'EXAMPLE',
        rir: 'ARIN',
      });
      expect(textOf(result)).toContain('AS15169');
      expect(textOf(result)).toContain('ARIN');
      expect(http.calls.map((call) => new URL(call.request.url).pathname)).toEqual([
        '/rdap/asn.json',
        '/autnum/15169',
      ]);
    },
  );

  it.each(['8.8.8.8', '8.8.8.8/24', '2001:4860:4860::8888'])(
    'preserves query and base-address lookup for %s',
    async (ip) => {
      http = upstream({
        dns: (_type, url) =>
          Response.json({
            Status: 0,
            Answer: [
              { type: 12, name: url.searchParams.get('name'), TTL: 60, data: 'dns.example.' },
            ],
          }),
      });
      const result = await runToolContract(whoisLookupIp, { ip });
      expect(result.isError).not.toBe(true);
      expect(result.structuredContent).toMatchObject({
        ip,
        name: 'EXAMPLE',
        rdap_source: 'ARIN',
        ptr: 'dns.example',
      });
      expect(textOf(result)).toContain(ip);
      expect(textOf(result)).toContain('dns.example');
      expect(http.calls[1]?.request.url).toBe(`https://rdap.test/ip/${ip.split('/')[0]}`);
    },
  );

  it('retains PTR resolver diagnostics alongside a successful reverse lookup', async () => {
    http = upstream({
      dns: (_, url) =>
        url.hostname === 'cloudflare-dns.com'
          ? Response.json({ Status: 2, Comment: ['EDE(6): DNSSEC Bogus'] })
          : Response.json({
              Status: 0,
              Answer: [{ type: 12, name: '8.8.8.8.in-addr.arpa.', TTL: 60, data: 'dns.example.' }],
            }),
    });
    const result = await runToolContract(whoisLookupIp, { ip: '::ffff:8.8.8.8/120' });
    expect(result.structuredContent).toMatchObject({
      ptr: 'dns.example',
      ptr_status: 'found',
      ptr_extended_errors: [{ resolver: 'cloudflare', code: 6, text: 'DNSSEC Bogus' }],
      covers_query: null,
    });
    expect(textOf(result)).toContain('cloudflare EDE(6): DNSSEC Bogus');
    expect(textOf(result)).toContain('dns.example');
    expect(http.calls).toHaveLength(4);
  });

  it('retains no RDAP coverage as unknown availability data', async () => {
    http = upstream({ coverage: false });
    const result = await runToolContract(whoisCheckAvailability, { domain: 'example.local' });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toEqual({
      domain: 'example.local',
      available: null,
      registration_status: 'unknown',
      rdap_coverage: false,
    });
    expect(textOf(result)).toContain('Unknown');
    expect(http.calls).toHaveLength(3);
  });

  it.each(['ip', 'asn'] as const)('preserves %s 404 recovery and never retries', async (kind) => {
    http = upstream({ rdap: () => new Response(null, { status: 404 }) });
    const result =
      kind === 'ip'
        ? await runToolContract(whoisLookupIp, { ip: '8.8.8.8' })
        : await runToolContract(whoisLookupAsn, { asn: 'AS15169' });
    expect(result.structuredContent).toMatchObject({
      error: {
        code: JsonRpcErrorCode.NotFound,
        data: { reason: `${kind}_not_found`, recovery: { hint: expect.any(String) } },
      },
    });
    expect(textOf(result)).toContain('Recovery:');
    expect(http.calls).toHaveLength(2);
  });
});

describe('ASN regression #5', () => {
  it.each([
    'AS15169abc',
    '1.5',
    '1e3',
    'AS+ 15169',
    '+ 15169',
    '151 69',
    'AS++15169',
    'A15169',
    '0',
    '-1',
    '4294967296',
    '9007199254740993',
    'AS',
    '',
  ])('rejects the entire invalid token %j before fetch with recovery', async (asn) => {
    const semantic = ['0', '4294967296', '9007199254740993'].includes(asn);
    http = upstream();
    const result = await runToolContract(whoisLookupAsn, { asn });
    expect(result.structuredContent).toMatchObject({
      error: {
        code: semantic ? JsonRpcErrorCode.ValidationError : JsonRpcErrorCode.InvalidParams,
        data: {
          reason: semantic ? 'invalid_asn' : 'invalid_arguments',
          recovery: { hint: expect.any(String) },
        },
      },
    });
    expect(textOf(result)).toContain(semantic ? 'Recovery:' : 'asn:');
    expect(http.calls).toHaveLength(0);
  });
  it.each([
    [' AS15169 ', 'AS15169'],
    ['\tas +0015169\n', 'AS15169'],
    ['1', 'AS1'],
    ['4199999999', 'AS4199999999'],
  ])('accepts complete in-range token %j', async (asn, normalized) => {
    http = upstream();
    const result = await runToolContract(whoisLookupAsn, { asn });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({ asn: normalized });
    expect(textOf(result)).toContain(normalized);
  });
  it('recognizes the maximum ASN as syntactically valid but reserved (#63)', async () => {
    http = upstream();
    const result = await runToolContract(whoisLookupAsn, { asn: '4294967295' });
    expect(result.structuredContent).toMatchObject({
      error: { data: { reason: 'reserved_asn', retryable: false } },
    });
    expect(textOf(result)).toContain('4294967295');
    expect(http.calls).toHaveLength(0);
  });
  it('rejects a boolean without fetching', async () => {
    http = upstream();
    // @ts-expect-error Deliberately exercise wrong-type input at the contract boundary.
    const result = await runToolContract(whoisLookupAsn, { asn: true });
    expect(result.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
    });
    expect(http.calls).toHaveLength(0);
  });
});

describe('IP regression #6', () => {
  it.each([
    ['8.8.8.8/24\n', '8.8.8.8/24'],
    ['8.8.8.8/24\r', '8.8.8.8/24'],
    [' 8.8.8.8', '8.8.8.8'],
    ['8.8.8.8 ', '8.8.8.8'],
  ] as const)('repairs padding on %j only at the framework boundary', async (ip, canonical) => {
    http = upstream();
    expect(validateIp(ip).valid).toBe(false);
    expect(whoisLookupIp.input.safeParse({ ip }).success).toBe(false);
    const result = await runToolContract(whoisLookupIp, { ip });
    expect(result.structuredContent).toMatchObject({ ip: canonical });
    expect(textOf(result)).toContain(canonical);
    expect(http.calls[1]?.request.url).toBe('https://rdap.test/ip/8.8.8.8');
  });

  it.each([
    '8.8.8.8/24/garbage',
    '8.8.8.8/24garbage',
    '8.8.8.8/24.5',
    '8.8.8.8/+24',
    '8.8.8.8/ 24',
    '8.8.8.8/',
    '8.8.8.8/33',
    '8.8.8.8/-1',
    '8.8.8.8//',
    '08.8.8.8',
    '256.1.1.1',
    '2001:::1',
    ':::',
    '1:2:3',
    '12345::1',
    '1::2::3',
    '1:2:3:4:5:6:7:8:9',
    '1:2:3:4:5:6:7::8',
    '2001:db8::1/129',
    '2001:db8::1%en0',
    '[2001:db8::1]',
  ])('rejects malformed IP %j without fetch', async (ip) => {
    const semantic = [
      '8.8.8.8/33',
      '08.8.8.8',
      '256.1.1.1',
      '2001:::1',
      ':::',
      '1:2:3',
      '12345::1',
      '1::2::3',
      '1:2:3:4:5:6:7:8:9',
      '1:2:3:4:5:6:7::8',
      '2001:db8::1/129',
    ].includes(ip);
    http = upstream();
    expect(validateIp(ip).valid).toBe(false);
    const result = await runToolContract(whoisLookupIp, { ip });
    expect(result.structuredContent).toMatchObject({
      error: {
        code: semantic ? JsonRpcErrorCode.ValidationError : JsonRpcErrorCode.InvalidParams,
        data: {
          reason: semantic ? 'invalid_ip' : 'invalid_arguments',
          recovery: { hint: expect.any(String) },
        },
      },
    });
    expect(textOf(result)).toContain(semantic ? 'Recovery:' : 'ip:');
    expect(http.calls).toHaveLength(0);
  });

  it.each([
    '0.0.0.0',
    '0.255.255.255',
    '10.0.0.0',
    '10.255.255.255',
    '100.64.0.0',
    '100.127.255.255',
    '127.0.0.0',
    '127.255.255.255',
    '169.254.0.0',
    '169.254.255.255',
    '172.16.0.0',
    '172.31.255.255',
    '192.168.0.0',
    '192.168.255.255',
    '255.0.0.0',
    '255.255.255.255',
    '::1',
    '0:0:0:0:0:0:0:1',
    '0000:0000:0000:0000:0000:0000:0000:0001',
    'fc00::',
    'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
    'fe80::',
    'fe90::1',
    'febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
    '::ffff:192.168.1.1',
    '0:0:0:0:0:ffff:c0a8:101',
    '::ffff:10.1.2.3/128',
  ])('excludes numeric policy address %s', async (ip) => {
    http = upstream();
    const result = await runToolContract(whoisLookupIp, { ip });
    expect(result.structuredContent).toMatchObject({
      error: {
        code: JsonRpcErrorCode.ValidationError,
        data: { reason: 'private_range', recovery: { hint: expect.any(String) } },
      },
    });
    expect(textOf(result)).toContain('Recovery:');
    expect(http.calls).toHaveLength(0);
  });

  it.each([
    '1.0.0.0',
    '9.255.255.255',
    '11.0.0.0',
    '100.63.255.255',
    '100.128.0.0',
    '126.255.255.255',
    '128.0.0.0',
    '169.253.255.255',
    '169.255.0.0',
    '172.15.255.255',
    '172.32.0.0',
    '192.167.255.255',
    '192.169.0.0',
    '254.255.255.255',
    '192.0.2.1',
    '198.51.100.1',
    '203.0.113.1',
    '224.0.0.1',
    '240.0.0.1',
    '::',
    '::10',
    '2001:db8::1',
    'fbff:ffff::1',
    'fe00::1',
    'fe7f:ffff::1',
    'fec0::1',
    '8.8.8.8/0',
    '8.8.8.8/32',
    '2001:db8::1/0',
    '2001:db8::1/128',
  ])('leaves %s eligible for RDAP', async (ip) => {
    http = upstream();
    const result = await runToolContract(whoisLookupIp, { ip });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({ ip, ptr: null });
    expect(http.calls).toHaveLength(3);
  });

  it.each(['::ffff:8.8.8.8', '::ffff:0808:0808', '0:0:0:0:0:FFFF:808:808/120'])(
    'routes mapped IPv4 %s to IPv4 RDAP and PTR',
    async (ip) => {
      http = upstream();
      const result = await runToolContract(whoisLookupIp, { ip });
      expect(result.isError).not.toBe(true);
      expect(result.structuredContent).toMatchObject({ ip });
      expect(http.calls[0]?.request.url).toBe('https://data.iana.org/rdap/ipv4.json');
      expect(http.calls[1]?.request.url).toBe('https://rdap.test/ip/8.8.8.8');
      expect(new URL(http.calls[2]!.request.url).searchParams.get('name')).toBe(
        '8.8.8.8.in-addr.arpa',
      );
    },
  );

  it.each(['2001:db8::192.0.2.1', '2001:0db8:0:0:0:0:c000:0201', '2001:db8::c000:201/64'])(
    'uses 32 PTR nibbles for ordinary IPv6 %s',
    async (ip) => {
      http = upstream();
      const result = await runToolContract(whoisLookupIp, { ip });
      expect(result.isError).not.toBe(true);
      expect(new URL(http.calls[2]!.request.url).searchParams.get('name')).toBe(
        `${'20010db80000000000000000c0000201'.split('').reverse().join('.')}.ip6.arpa`,
      );
    },
  );
});

describe('RIR hostname regression #12', () => {
  it.each(['arin', 'ripe', 'apnic', 'lacnic', 'afrinic'])(
    'labels %s only from a parsed self-link hostname',
    async (rir) => {
      for (const kind of ['ip', 'asn'] as const) {
        for (const [href, expected] of [
          [`https://rdap.${rir.toUpperCase()}.NET./object`, rir.toUpperCase()],
          [`https://${rir}.net/object`, rir.toUpperCase()],
          [`https://evil.example/path/${rir}.net`, undefined],
          [`https://evil.example/?source=${rir}.net`, undefined],
          [`https://${rir}.net@evil.example/object`, undefined],
          [`https://${rir}.net.evil.example/object`, undefined],
          [`https://not${rir}.net/object`, undefined],
          [`not a URL ${rir}.net`, undefined],
          [undefined, undefined],
        ]) {
          http = upstream({
            rdap: () =>
              Response.json({
                name: 'EXAMPLE',
                links:
                  href === undefined
                    ? [{ rel: 'alternate', href: `https://${rir}.net` }]
                    : [{ rel: 'self', href }],
              }),
          });
          const result =
            kind === 'ip'
              ? await runToolContract(whoisLookupIp, { ip: '8.8.8.8' })
              : await runToolContract(whoisLookupAsn, { asn: '15169' });
          expect(result.isError, `${kind} ${href}`).not.toBe(true);
          if (expected) {
            expect(result.structuredContent).toHaveProperty(
              kind === 'ip' ? 'rdap_source' : 'rir',
              expected,
            );
            expect(textOf(result)).toContain(expected);
          } else {
            expect(result.structuredContent).not.toHaveProperty(
              kind === 'ip' ? 'rdap_source' : 'rir',
            );
            expect(textOf(result)).not.toContain(kind === 'ip' ? '**RIR Source:**' : '**RIR:**');
          }
          http.restore();
          vi.restoreAllMocks();
        }
      }
    },
  );
});
