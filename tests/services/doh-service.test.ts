/**
 * @fileoverview Real DoH routing, fallback, and query provenance contracts.
 * @module tests/services/doh-service.test
 */

import {
  createFetchMock,
  createMockContext,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { getServerConfig } from '@/config/server-config.js';
import { whoisGetDns } from '@/mcp-server/tools/definitions/whois-get-dns.tool.js';
import { DohService } from '@/services/doh/doh-service.js';
import type { DnsRecordType } from '@/services/doh/types.js';
import { textOf, upstream } from '../helpers/upstream.js';

let http: ReturnType<typeof upstream>;
afterEach(() => {
  http?.restore();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('DoH characterization', () => {
  it('retains duplicate CNAME observations from one reply in their original order', async () => {
    http = upstream({
      dns: () =>
        Response.json({
          Status: 0,
          Answer: [30, 0].map((TTL) => ({
            name: 'www.example.com.',
            type: 5,
            TTL,
            data: 'a.example.com.',
          })),
        }),
    });
    const result = await runToolContract(whoisGetDns, {
      domain: 'www.example.com',
      types: ['CNAME', 'CNAME'],
    });
    expect(http.calls).toHaveLength(1);
    expect(result.structuredContent).toMatchObject({
      records: [{ ttl: 30 }, { ttl: 0 }],
    });
    expect(textOf(result).match(/TTL: \d+s/g)).toEqual(['TTL: 30s', 'TTL: 0s']);
  });

  it('keeps ordinary SERVFAIL retryable even with AD false and unrelated comments', async () => {
    vi.useFakeTimers();
    http = upstream({
      dns: () => Response.json({ Status: 2, AD: false, Comment: ['No reachable authority'] }),
    });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['CAA'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(http.calls).toHaveLength(3);
    expect(result.structuredContent).toMatchObject({
      error: { data: { retryable: true, reason: 'dns_response_failed', resolver: 'nextdns' } },
    });
    expect(textOf(result)).toContain('Retry the DNS query later');
  });
  it('retains the supported NXDOMAIN answer chain and provenance (#29)', async () => {
    const answers = [
      { type: 5, name: 'example.com.', TTL: 60, data: 'second.example.' },
      { type: 5, name: 'second.example.', TTL: 30, data: 'absent.example.' },
      { type: 999, name: 'example.com.', TTL: 1, data: 'unsupported' },
    ];
    http = upstream({ dns: () => Response.json({ Status: 3, TC: false, Answer: answers }) });
    const result = await runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      nxdomain: true,
      records: answers
        .slice(0, 2)
        .map(({ name, TTL, data }) => ({ type: 'CNAME', name, ttl: TTL, data })),
      query_sources: [{ type: 'A', source: 'cloudflare' }],
    });
    for (const answer of answers.slice(0, 2)) {
      expect(textOf(result)).toContain(answer.name);
      expect(textOf(result)).toContain(answer.data);
      expect(textOf(result)).toContain(`TTL: ${answer.TTL}s`);
    }
    expect(textOf(result)).toContain('A: cloudflare');
  });
  it('keeps PTR NXDOMAIN terminal even when an alias is present (#29)', async () => {
    http = upstream({
      dns: () =>
        Response.json({
          Status: 3,
          Answer: [{ type: 5, name: '1.2.0.192.in-addr.arpa.', TTL: 60, data: 'absent.example.' }],
        }),
    });
    expect(await new DohService().ptrLookup('1.2.0.192.in-addr.arpa', createMockContext())).toEqual(
      { ptr: null, ptr_status: 'not_found' },
    );
    expect(http.calls).toHaveLength(1);
  });
  it('keeps one total deadline across successive PTR aliases (#22)', async () => {
    vi.useFakeTimers();
    vi.spyOn(AbortSignal, 'timeout').mockImplementation((ms) => {
      const controller = new AbortController();
      setTimeout(
        () => controller.abort(new DOMException('Total deadline exceeded', 'TimeoutError')),
        ms,
      );
      return controller.signal;
    });
    let calls = 0;
    const httpBoundary = await import('@cyanheads/mcp-ts-core/testing');
    const original = httpBoundary.createFetchMock([
      {
        match: (request) => new URL(request.url).hostname === 'cloudflare-dns.com',
        respond: (request) =>
          new Promise<Response>((resolve, reject) => {
            calls++;
            const timer = setTimeout(
              () =>
                resolve(
                  Response.json({
                    Status: 0,
                    Answer: [
                      {
                        type: 5,
                        name: new URL(request.url).searchParams.get('name'),
                        TTL: 60,
                        data: `${calls}.alias.example.`,
                      },
                    ],
                  }),
                ),
              getServerConfig().dohTimeoutMs / 2,
            );
            request.signal.addEventListener(
              'abort',
              () => {
                clearTimeout(timer);
                reject(request.signal.reason);
              },
              { once: true },
            );
          }),
      },
    ]);
    original.install();
    try {
      const pending = new DohService().ptrLookup('1.2.0.192.in-addr.arpa', createMockContext());
      await vi.advanceTimersByTimeAsync(getServerConfig().dohTimeoutMs);
      expect(await pending).toMatchObject({
        ptr: null,
        ptr_status: 'failed',
        ptr_source_error: expect.stringMatching(/deadline|timeout/i),
      });
      expect(calls).toBe(2);
      expect(original.calls).toHaveLength(2);
    } finally {
      original.restore();
    }
  });
  it.each(['found', 'loop', 'limit'] as const)(
    'walks several alias-only replies to %s (#22)',
    async (outcome) => {
      http = upstream({
        dns: (_type, url) => {
          const owner = url.searchParams.get('name')!;
          const hop = owner === '1.2.0.192.in-addr.arpa' ? 0 : Number(owner.split('.')[0]);
          const found = outcome === 'found' && hop === 3;
          return Response.json({
            Status: 0,
            Answer: [
              {
                type: found ? 12 : 5,
                name: `${owner.toUpperCase()}.`,
                TTL: 60,
                data: found
                  ? 'ACTUAL.EXAMPLE.'
                  : outcome === 'loop' && hop === 2
                    ? '1.alias.example.'
                    : `${hop + 1}.alias.example.`,
              },
            ],
          });
        },
      });
      const result = await new DohService().ptrLookup(
        '1.2.0.192.in-addr.arpa',
        createMockContext(),
      );
      expect(result).toMatchObject({
        ptr: outcome === 'found' ? 'actual.example' : null,
        ptr_status: outcome === 'found' ? 'found' : 'failed',
      });
      expect(http.calls).toHaveLength(outcome === 'found' ? 4 : outcome === 'loop' ? 3 : 6);
      if (result.ptr_status === 'failed') expect(result.ptr_source_error).toContain('limit');
    },
  );
  it('ignores unrelated aliases and PTR owners (#22)', async () => {
    http = upstream({
      dns: () =>
        Response.json({
          Status: 0,
          Answer: [
            { type: 5, name: 'unrelated.example.', TTL: 60, data: 'private.example.' },
            { type: 12, name: 'unrelated.example.', TTL: 60, data: 'wrong.example.' },
          ],
        }),
    });
    expect(await new DohService().ptrLookup('1.2.0.192.in-addr.arpa', createMockContext())).toEqual(
      { ptr: null, ptr_status: 'not_found' },
    );
    expect(http.calls).toHaveLength(1);
  });
  it('stops retries and fallback after caller abort (#16/#22)', async () => {
    vi.useFakeTimers();
    const controller = new AbortController();
    const started = Promise.withResolvers<void>();
    http = upstream({
      dns: () => {
        started.resolve();
        return new Response(null, { status: 503 });
      },
    });
    const pending = runToolContract(
      whoisGetDns,
      { domain: 'example.com', types: ['A'] },
      { context: { signal: controller.signal } },
    );
    await started.promise;
    controller.abort();
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(result.structuredContent).toMatchObject({ error: { code: -32011 } });
    expect(http.calls).toHaveLength(1);
    expect(textOf(result)).toMatch(/abort|cancel/i);
  });
  it('does not turn an aborted PTR call into partial success (#22)', async () => {
    const controller = new AbortController();
    http = upstream({
      dns: () => {
        controller.abort();
        return Response.json({ Status: 0 });
      },
    });
    await expect(
      new DohService().ptrLookup(
        '1.2.0.192.in-addr.arpa',
        createMockContext({ signal: controller.signal }),
      ),
    ).rejects.toThrow();
    expect(http.calls).toHaveLength(1);
  });
  it.each(['_dmarc.github.com', '_netblocks.google.com', 'github.com.'])(
    'accepts DNS owner %s (#17)',
    async (domain) => {
      http = upstream();
      const result = await runToolContract(whoisGetDns, { domain, types: ['TXT'] });
      expect(result.isError).not.toBe(true);
      expect(result.structuredContent).toMatchObject({ domain: domain.replace(/\.$/, '') });
      expect(new URL(http.calls[0]!.request.url).searchParams.get('name')).toBe(
        domain.replace(/\.$/, ''),
      );
    },
  );

  it('renders each complete TXT literal in a sized fence (#23)', async () => {
    const values = [
      '',
      '  literal ` <tag> **bold** [link](https://example.com) | \\  ',
      '```\nend',
      'duplicate',
      'duplicate',
    ];
    http = upstream({
      dns: () =>
        Response.json({
          Status: 0,
          Answer: values.map((data) => ({ type: 16, name: 'example.com.', TTL: 60, data })),
        }),
    });
    const result = await runToolContract(whoisGetDns, { domain: 'example.com', types: ['TXT'] });
    const literals = [
      ...textOf(result).matchAll(/values: (\d+)\n(`{3,})\n([\s\S]*?)\n\2$/gm),
    ].flatMap(([, size, , body]) => {
      const records = size === '1' ? [body] : body?.split('\n');
      expect(records).toHaveLength(Number(size));
      return records;
    });
    expect(textOf(result).match(/values: \d+/g)).toEqual(['values: 2', 'values: 1', 'values: 2']);
    expect(literals).toEqual(values);
    expect(result.structuredContent).toMatchObject({ records: values.map((data) => ({ data })) });
    expect(textOf(result)).toContain('TTL: 60s');
  });

  it.each([2, 5])('rejects exhausted DNS status %s with recovery (#16)', async (Status) => {
    vi.useFakeTimers();
    http = upstream({ dns: () => Response.json({ Status }) });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'dns_response_failed',
          type: 'A',
          resolver: 'nextdns',
          status: Status,
          recovery: { hint: expect.any(String) },
        },
      },
    });
    expect(textOf(result)).toContain('dns_response_failed');
    expect(textOf(result)).toContain('Recovery:');
  });

  it('rejects truncated answers rather than consuming them (#16)', async () => {
    vi.useFakeTimers();
    http = upstream({ dns: () => Response.json({ Status: 0, TC: true }) });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    await vi.runAllTimersAsync();
    expect((await pending).structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'dns_response_failed',
          truncated: true,
        },
      },
    });
  });

  it('selects only a reachable PTR after a CNAME (#22)', async () => {
    http = upstream({
      dns: () =>
        Response.json({
          Status: 0,
          Answer: [
            { type: 5, name: '1.2.0.192.in-addr.arpa.', TTL: 60, data: '1.range.example.' },
            { type: 12, name: 'unrelated.example.', TTL: 60, data: 'wrong.example.' },
            { type: 12, name: '1.range.example.', TTL: 60, data: 'actual-host.example.' },
          ],
        }),
    });
    expect(await new DohService().ptrLookup('1.2.0.192.in-addr.arpa', createMockContext())).toEqual(
      { ptr: 'actual-host.example', ptr_status: 'found' },
    );
  });

  it('uses Cloudflare primary and NextDNS-only CAA with the legacy aggregate', async () => {
    http = upstream();
    const result = await new DohService().lookup('example.com', ['A', 'CAA'], createMockContext());
    expect(result).toMatchObject({ records: [], nxdomain: false, source: 'cloudflare' });
    expect(http.calls.map((call) => new URL(call.request.url).hostname)).toEqual([
      'cloudflare-dns.com',
      'dns.nextdns.io',
    ]);
  });

  it('falls back to NextDNS after a failed Cloudflare attempt', async () => {
    http = upstream({
      dns: (_type, url) =>
        url.hostname === 'cloudflare-dns.com'
          ? new Response(null, { status: 400 })
          : Response.json({ Status: 0 }),
    });
    const result = await new DohService().lookup('example.com', ['A'], createMockContext());
    expect(result.source).toBe('nextdns');
    expect(http.calls.map((call) => new URL(call.request.url).hostname)).toEqual([
      'cloudflare-dns.com',
      'dns.nextdns.io',
    ]);
  });

  it.each([0, 3])('preserves DNS status %s as data', async (Status) => {
    http = upstream({ dns: () => Response.json({ Status }) });
    const result = await runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      records: [],
      source: 'cloudflare',
      nxdomain: Status === 3,
    });
    expect(textOf(result)).toContain('cloudflare');
    expect(
      textOf(result)
        .split('\n')
        .filter((line) => line.startsWith('**NXDOMAIN:**')),
    ).toEqual([
      Status === 3
        ? '**NXDOMAIN:** Yes — at least one query returned NXDOMAIN'
        : '**NXDOMAIN:** No',
    ]);
    if (Status === 0) expect(textOf(result)).toContain('No records');
  });

  it('omitting types dispatches exactly the five defaults', async () => {
    http = upstream();
    const result = await runToolContract(whoisGetDns, { domain: 'example.com' });
    expect(result.isError).not.toBe(true);
    expect(http.calls.map((call) => new URL(call.request.url).searchParams.get('type'))).toEqual([
      'A',
      'AAAA',
      'MX',
      'TXT',
      'NS',
    ]);
  });
});

describe('extended DoH record types (#39)', () => {
  it.each([
    [
      'SRV',
      33,
      '_xmpp-server._tcp.example.com',
      ['30 30 5269 Xmpp.Example.com'],
      ['30 30 5269 Xmpp.Example.com.'],
    ],
    [
      'DS',
      43,
      'example.com',
      ['2371 13 2 32996839a6d808afe3eb'],
      ['2371 13 2 32996839A6D808AFE3EB'],
    ],
    [
      'DNSKEY',
      48,
      'example.com',
      ['256 3 13 oJMRESz5E4gYzS/q==', '257 3 13 mdsswUyr3DPW+Q=='],
      ['257 3 13 mdsswUyr3DPW+Q==', '256 3 13 oJMRESz5E4gYzS/q=='],
    ],
    [
      'TLSA',
      52,
      '_25._tcp.mail.example.com',
      ['3 1 1 ( 38A88126A15AE8E643CE )'],
      ['3 1 1 38a88126a15ae8e643ce'],
    ],
    [
      'HTTPS',
      65,
      'example.com',
      ['1 . alpn=h3,h2 ipv4hint=192.0.2.1'],
      ['1 . alpn="h3,h2" ipv4hint="192.0.2.1"'],
    ],
  ] as const)(
    'maps %s answers from either resolver without changing RDATA',
    async (type, code, domain, primaryData, fallbackData) => {
      let fallback = false;
      const makeAnswers = (values: readonly string[]) =>
        values.map((data) => ({ type: code, name: `${domain}.`, TTL: 60, data }));
      http = upstream({
        dns: (_type, url) => {
          if (url.hostname === 'dns.nextdns.io')
            return Response.json({ Status: 0, Answer: makeAnswers(fallbackData) });
          if (fallback) return new Response(null, { status: 400 });
          return Response.json({ Status: 0, Answer: makeAnswers(primaryData) });
        },
      });
      for (const source of ['cloudflare', 'nextdns'] as const) {
        fallback = source === 'nextdns';
        const values = fallback ? fallbackData : primaryData;
        const result = await new DohService().lookup(domain, [type, type], createMockContext());
        expect(result).toEqual({
          domain,
          nxdomain: false,
          source,
          query_sources: [{ type, source, dnssec_validated: null }],
          records: values.map((data) => ({ type, name: `${domain}.`, ttl: 60, data })),
        });
        const text = textOf({ content: whoisGetDns.format!(whoisGetDns.output.parse(result)) });
        expect(text).toContain(`${type}: ${source}`);
        for (const data of values) expect(text).toContain(data);
      }
      expect(
        http.calls.map(({ request }) => {
          const url = new URL(request.url);
          return [url.hostname, url.searchParams.get('name'), url.searchParams.get('type')];
        }),
      ).toEqual([
        ['cloudflare-dns.com', domain, type],
        ['cloudflare-dns.com', domain, type],
        ['dns.nextdns.io', domain, type],
      ]);
    },
  );

  it('surfaces a DNS failure for an extended type after fallback', async () => {
    vi.useFakeTimers();
    http = upstream({ dns: () => Response.json({ Status: 2 }) });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['TLSA'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'dns_response_failed',
          type: 'TLSA',
          resolver: 'nextdns',
          status: 2,
          recovery: { hint: 'Retry the DNS query later or choose another record type.' },
        },
      },
    });
    expect(textOf(result)).toContain('dns_response_failed');
    expect(textOf(result)).toContain('Retry the DNS query later or choose another record type.');
    expect(http.calls.map(({ request }) => new URL(request.url).hostname)).toEqual([
      'cloudflare-dns.com',
      'cloudflare-dns.com',
      'cloudflare-dns.com',
      'dns.nextdns.io',
      'dns.nextdns.io',
      'dns.nextdns.io',
    ]);
  });
});

describe('DNS regression #9 and #10', () => {
  it('rejects explicit empty types at the public boundary before fetch (#9)', async () => {
    http = upstream();
    expect(whoisGetDns.input.safeParse({ domain: 'example.com', types: [] }).success).toBe(false);
    const result = await runToolContract(whoisGetDns, { domain: 'example.com', types: [] });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: { code: -32602, data: { reason: 'invalid_arguments' } },
    });
    expect(result.structuredContent).not.toHaveProperty('source');
    expect(textOf(result)).toContain('types');
    expect(textOf(result)).toContain('1');
    expect(textOf(result)).not.toContain('**Source');
    expect(textOf(result)).not.toContain('nextdns');
    expect(textOf(result)).not.toContain('cloudflare');
    expect(http.calls).toHaveLength(0);
  });

  it.each(['primary', 'mixed', 'partial-fallback', 'all-fallback'] as const)(
    'attributes %s responses in dispatch order with deduplication (#10)',
    async (mode) => {
      const secondReply = Promise.withResolvers<void>();
      http = upstream({
        dns: async (type, url) => {
          if (
            url.hostname === 'cloudflare-dns.com' &&
            (mode === 'all-fallback' || (mode === 'partial-fallback' && type === 'MX'))
          )
            return new Response(null, { status: 400 });
          if (type === 'A') await secondReply.promise;
          else secondReply.resolve();
          return Response.json({
            Status: 0,
            Answer: [
              {
                type: type === 'A' ? 5 : 15,
                name: 'example.com',
                TTL: 60,
                data: `${type}.example.com`,
              },
            ],
          });
        },
      });
      const types: DnsRecordType[] = mode === 'mixed' ? ['A', 'CAA', 'A'] : ['A', 'MX', 'A'];
      const result = await runToolContract(whoisGetDns, { domain: 'example.com', types });
      const querySources = [
        { type: 'A', source: mode === 'all-fallback' ? 'nextdns' : 'cloudflare' },
        { type: types[1], source: mode === 'primary' ? 'cloudflare' : 'nextdns' },
      ];
      expect(result.isError).not.toBe(true);
      expect(result.structuredContent).toMatchObject({
        source: mode === 'all-fallback' ? 'nextdns' : 'cloudflare',
        query_sources: querySources,
      });
      for (const query of querySources)
        expect(textOf(result)).toContain(`${query.type}: ${query.source}`);
      expect(http.calls).toHaveLength(
        mode === 'all-fallback' ? 4 : mode === 'partial-fallback' ? 3 : 2,
      );
    },
  );

  it.each([0, 3])('attributes empty status %s for every requested type (#10)', async (Status) => {
    http = upstream({ dns: () => Response.json({ Status }) });
    const result = await runToolContract(whoisGetDns, {
      domain: 'example.com',
      types: ['CAA', 'A'],
    });
    expect(result.structuredContent).toMatchObject({
      records: [],
      nxdomain: Status === 3,
      query_sources: [
        { type: 'CAA', source: 'nextdns' },
        { type: 'A', source: 'cloudflare' },
      ],
    });
    expect(textOf(result)).toContain('CAA: nextdns');
    expect(textOf(result)).toContain('A: cloudflare');
  });
});

describe('resolver DNSSEC evidence (#43)', () => {
  it.each([0, 3])('reports the successful resolver AD bit for empty status %s', async (Status) => {
    http = upstream({
      dns: (type) =>
        Response.json({
          Status,
          AD: new Map<string, unknown>([
            ['A', true],
            ['MX', false],
            ['TXT', 'true'],
          ]).get(type),
        }),
    });
    const result = await runToolContract(whoisGetDns, {
      domain: 'example.com',
      types: ['A', 'MX', 'TXT', 'NS'],
    });
    expect(result.structuredContent).toMatchObject({
      records: [],
      nxdomain: Status === 3,
      query_sources: [true, false, null, null].map((dnssec_validated) => ({ dnssec_validated })),
    });
    const text = textOf(result);
    expect(text).toContain('A: cloudflare (AD: true)');
    expect(text).toContain('MX: cloudflare (AD: false)');
    expect(text).toContain('NS: cloudflare (AD: unknown)');
  });

  it('discloses multiple primary errors beside the fallback answer only', async () => {
    vi.useFakeTimers();
    http = upstream({
      dns: (type, url) =>
        url.hostname === 'cloudflare-dns.com'
          ? Response.json({
              Status: 2,
              Comment: ['EDE(6): **Bogus**', null, 'EDE(10): RRSIGs Missing'],
            })
          : Response.json({ Status: 0, AD: type === 'CAA', Comment: 'EDE(6): ignore on success' }),
    });
    const pending = runToolContract(whoisGetDns, {
      domain: 'www.hhs.gov',
      types: ['DNSKEY', 'CAA'],
    });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(http.calls).toHaveLength(3);
    expect(result.structuredContent).toMatchObject({
      source: 'nextdns',
      query_sources: [
        {
          type: 'DNSKEY',
          source: 'nextdns',
          dnssec_validated: false,
          extended_errors: [
            { resolver: 'cloudflare', code: 6, text: '**Bogus**' },
            { resolver: 'cloudflare', code: 10, text: 'RRSIGs Missing' },
          ],
        },
        { type: 'CAA', source: 'nextdns', dnssec_validated: true },
      ],
    });
    const text = textOf(result);
    expect(text).toContain('DNSKEY: nextdns (AD: false)');
    expect(text).toContain('cloudflare EDE(6)');
    expect(text).toContain('```\n**Bogus**\n```');
    expect(text).toContain('cloudflare EDE(10): RRSIGs Missing');
    expect(text).not.toContain('ignore on success');
  });

  it.each([6, 7, 8, 9, 10, 11, 12])(
    'keeps primary EDE %i through generic fallback exhaustion',
    async (code) => {
      vi.useFakeTimers();
      http = upstream({
        dns: (_type, url) =>
          Response.json({
            Status: 2,
            Comment:
              url.hostname === 'cloudflare-dns.com'
                ? `EDE(${code}): validation failed`
                : ['EDE(22): No Reachable Authority'],
          }),
      });
      const pending = runToolContract(whoisGetDns, { domain: 'dnssec-failed.org', types: ['A'] });
      await vi.runAllTimersAsync();
      const result = await pending;
      expect(http.calls.map((c) => new URL(c.request.url).hostname)).toEqual([
        'cloudflare-dns.com',
        'dns.nextdns.io',
        'dns.nextdns.io',
        'dns.nextdns.io',
      ]);
      expect(result.structuredContent).toMatchObject({
        error: {
          data: {
            reason: 'dns_response_failed',
            retryable: false,
            status: 2,
            truncated: false,
            type: 'A',
            resolver: 'nextdns',
            retryAttempts: 3,
            extended_errors: [
              { resolver: 'cloudflare', code, text: 'validation failed' },
              { resolver: 'nextdns', code: 22, text: 'No Reachable Authority' },
            ],
            recovery: { hint: expect.stringMatching(/DS.*DNSKEY.*dnssec_signed/) },
          },
        },
      });
      expect(textOf(result)).toContain(`cloudflare EDE(${code}): validation failed`);
      expect(textOf(result)).toContain('nextdns EDE(22): No Reachable Authority');
      expect(textOf(result)).toMatch(/Recovery: .*DS.*DNSKEY.*dnssec_signed/);
      expect(textOf(result)).toContain('not retryable');
    },
  );

  it.each([
    [2, false, ['EDE(9): DNSKEY Missing'], 1],
    [2, true, ['EDE(9): DNSKEY Missing'], 3],
    [5, false, ['EDE(9): DNSKEY Missing'], 3],
    [2, false, ['EDE(5): Unknown', 'EDE(13): Cached Error'], 3],
    [2, false, ['not EDE(9): false', 'EDE(6x): bogus', 'EDE(65536): invalid', {}, null], 3],
  ] as const)('classifies CAA RCODE %i TC %s with %j', async (Status, TC, Comment, count) => {
    vi.useFakeTimers();
    http = upstream({ dns: () => Response.json({ Status, TC, Comment }) });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['CAA'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(http.calls).toHaveLength(count);
    expect(result.structuredContent).toMatchObject({
      error: { data: { retryable: count > 1, status: Status, truncated: TC } },
    });
    if (Comment.some((value) => value === null))
      expect(result.structuredContent).not.toHaveProperty('error.data.extended_errors');
  });

  it('keeps fallback diagnostics across separate PTR alias replies', async () => {
    vi.useFakeTimers();
    http = upstream({
      dns: (_type, url) => {
        const name = url.searchParams.get('name');
        if (url.hostname === 'cloudflare-dns.com')
          return Response.json({ Status: 2, Comment: [`EDE(9): ${name}`] });
        const first = name === '1.2.0.192.in-addr.arpa';
        return Response.json({
          Status: 0,
          Answer: [
            { name, type: first ? 5 : 12, TTL: 1, data: first ? 'alias.example.' : 'ptr.example.' },
          ],
        });
      },
    });
    const pending = new DohService().ptrLookup('1.2.0.192.in-addr.arpa', createMockContext());
    await vi.runAllTimersAsync();
    expect(await pending).toEqual({
      ptr_status: 'found',
      ptr: 'ptr.example',
      ptr_extended_errors: [
        { resolver: 'cloudflare', code: 9, text: '1.2.0.192.in-addr.arpa' },
        { resolver: 'cloudflare', code: 9, text: 'alias.example' },
      ],
    });
    expect(http.calls).toHaveLength(4);
  });
});

describe('CNAME observations across queries (#46)', () => {
  it('folds two hops across the defaults in request order, even when A finishes last', async () => {
    const release = Promise.withResolvers<void>();
    http = upstream({
      dns: async (type) => {
        if (type === 'A') await release.promise;
        if (type === 'NS') release.resolve();
        return Response.json({
          Status: 0,
          Answer: [
            {
              name: type === 'A' ? 'WWW.example.com.' : 'www.example.com',
              type: 5,
              TTL: type === 'NS' ? 0 : 45,
              data: 'middle.example.',
            },
            {
              name: 'middle.example.',
              type: 5,
              TTL: type === 'MX' ? 1 : 30,
              data: type === 'A' ? 'END.example.' : 'end.example',
            },
            ...(type === 'A'
              ? [{ name: 'end.example.', type: 1, TTL: 29, data: '192.0.2.1' }]
              : []),
          ],
        });
      },
    });
    const result = await runToolContract(whoisGetDns, { domain: 'www.example.com' });
    expect(http.calls).toHaveLength(5);
    expect(result.structuredContent).toMatchObject({
      records: [
        { type: 'CNAME', name: 'WWW.example.com.', data: 'middle.example.', ttl: 0 },
        { type: 'CNAME', name: 'middle.example.', data: 'END.example.', ttl: 1 },
        { type: 'A', data: '192.0.2.1', ttl: 29 },
      ],
    });
    expect(textOf(result).match(/TTL: \d+s/g)).toEqual(['TTL: 0s', 'TTL: 1s', 'TTL: 29s']);
    expect(textOf(result)).toContain('name: WWW.example.com.');
    expect(textOf(result)).toContain('END.example.');
  });

  it('matches occurrences across CNAME, CAA and NXDOMAIN, retaining distinct edges', async () => {
    http = upstream({
      dns: (type) => {
        const alias = { name: 'www.example.com.', type: 5, TTL: 60, data: 'first.example.' };
        return Response.json({
          Status: type === 'A' ? 3 : 0,
          Answer:
            type === 'CAA'
              ? [
                  { ...alias, TTL: 50 },
                  { ...alias, TTL: 1 },
                  { ...alias, data: 'other.example.' },
                  { ...alias, name: 'other.example.' },
                ]
              : [alias, { ...alias, TTL: 20 }],
        });
      },
    });
    const result = await runToolContract(whoisGetDns, {
      domain: 'www.example.com',
      types: ['CNAME', 'A', 'CAA', 'A'],
    });
    expect(result.structuredContent).toMatchObject({
      nxdomain: true,
      source: 'cloudflare',
      query_sources: [{ type: 'CNAME' }, { type: 'A' }, { type: 'CAA', source: 'nextdns' }],
      records: [{ ttl: 50 }, { ttl: 1 }, { data: 'other.example.' }, { name: 'other.example.' }],
    });
    expect(textOf(result).match(/TTL: \d+s/g)).toEqual([
      'TTL: 50s',
      'TTL: 1s',
      'TTL: 60s',
      'TTL: 60s',
    ]);
  });
});

describe('diagnostic provenance through retries (#43)', () => {
  it('retains the primary diagnosis without replacing a fallback HTTP failure', async () => {
    vi.useFakeTimers();
    http = upstream({
      dns: (_type, url) =>
        url.hostname === 'cloudflare-dns.com'
          ? Response.json({ Status: 2, Comment: 'EDE(9): DNSKEY Missing' })
          : new Response(null, { status: 503 }),
    });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(http.calls).toHaveLength(4);
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          retryAttempts: 3,
          extended_errors: [{ resolver: 'cloudflare', code: 9, text: 'DNSKEY Missing' }],
        },
      },
    });
    expect(result.structuredContent).not.toHaveProperty('error.data.reason', 'dns_response_failed');
    expect(textOf(result)).toContain('503');
    expect(textOf(result)).toContain('cloudflare EDE(9): DNSKEY Missing');
  });

  it('does not claim fallback for a retry answered by the same resolver', async () => {
    vi.useFakeTimers();
    let attempts = 0;
    http = upstream({
      dns: () =>
        ++attempts === 1
          ? Response.json({ Status: 2, Comment: 'EDE(22): No Reachable Authority' })
          : Response.json({ Status: 0, AD: true }),
    });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(result.structuredContent).toMatchObject({
      query_sources: [
        {
          source: 'cloudflare',
          dnssec_validated: true,
          extended_errors: [{ resolver: 'cloudflare', code: 22, text: 'No Reachable Authority' }],
        },
      ],
    });
    expect(textOf(result)).not.toMatch(/fallback/i);
    expect(textOf(result)).toContain('retry');
    expect(textOf(result)).toContain('cloudflare EDE(22): No Reachable Authority');
  });
});

describe('sparse DoH evidence', () => {
  it('ignores unusable optional diagnostics and unknown record payloads', async () => {
    http = upstream({
      dns: (type) =>
        Response.json({
          Status: 0,
          TC: null,
          AD: {},
          Comment: { reason: 'EDE(9): invalid' },
          Answer:
            type === 'A'
              ? [{ type: 65001 }, { type: 1, name: 'example.com', TTL: 0, data: '192.0.2.1' }]
              : null,
        }),
    });
    vi.useFakeTimers();
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A', 'MX'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(http.calls).toHaveLength(2);
    expect(result.structuredContent).toMatchObject({
      records: [{ type: 'A', ttl: 0, data: '192.0.2.1' }],
      query_sources: [{ dnssec_validated: null }, { dnssec_validated: null }],
    });
    expect(textOf(result)).not.toContain('invalid');
  });
  it('ignores partial Answer fields on failed responses before reading EDEs', async () => {
    vi.useFakeTimers();
    http = upstream({
      dns: () =>
        Response.json({ Status: 2, Answer: [{ type: 1 }], Comment: 'EDE(9): DNSKEY Missing' }),
    });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(http.calls).toHaveLength(2);
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'dns_response_failed',
          retryable: false,
          extended_errors: [
            { resolver: 'cloudflare', code: 9 },
            { resolver: 'nextdns', code: 9 },
          ],
        },
      },
    });
  });
  it('leaves a cancelled fallback as cancellation even with primary diagnostics', async () => {
    const controller = new AbortController();
    http = upstream({
      dns: (_type, url) => {
        if (url.hostname === 'dns.nextdns.io') controller.abort();
        return Response.json({ Status: 2, Comment: 'EDE(6): bogus' });
      },
    });
    const result = await runToolContract(
      whoisGetDns,
      { domain: 'example.com', types: ['A'] },
      { context: { signal: controller.signal } },
    );
    expect(http.calls).toHaveLength(2);
    expect(result.structuredContent).toMatchObject({ error: { code: -32011 } });
    expect(textOf(result)).not.toContain('EDE(6)');
  });
});

describe('DoH envelope controls', () => {
  it('accepts sparse fallback data after a malformed primary reply', async () => {
    vi.useFakeTimers();
    http = upstream({
      dns: (_type, url) =>
        url.hostname === 'cloudflare-dns.com'
          ? new Response('not json')
          : Response.json({ Status: 0, Answer: null, TC: null, AD: null }),
    });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(result.structuredContent).toMatchObject({
      records: [],
      query_sources: [{ type: 'A', source: 'nextdns', dnssec_validated: null }],
    });
    expect(textOf(result)).toContain('A: nextdns (AD: unknown)');
  });
});

describe('DNS failure selection (#43)', () => {
  it.each([403, 408, 425, 503, 504])(
    'keeps HTTP %i distinct from a DNS timeout (#55)',
    async (status) => {
      vi.useFakeTimers();
      http = upstream({ dns: () => new Response(null, { status }) });
      const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
      await vi.runAllTimersAsync();
      const result = await pending;
      expect(result.structuredContent).toMatchObject({
        error: { data: { status, errorSource: 'FetchHttpError' } },
      });
      expect(result.structuredContent).not.toHaveProperty(
        'error.data.reason',
        'dns_response_failed',
      );
      expect(textOf(result)).toContain(String(status));
      expect(textOf(result)).not.toContain('Retry the timed out DNS query');
      if (status === 425) {
        expect(result.structuredContent).toHaveProperty(
          'error.data.recovery.hint',
          expect.stringContaining('Too Early'),
        );
        expect(textOf(result)).not.toContain('did not answer in time');
      } else expect(textOf(result)).not.toContain('Too Early');
    },
  );

  it.each([false, true])(
    'keeps timeout identity with partial success %s (#55)',
    async (partial) => {
      vi.useFakeTimers();
      http = upstream();
      const mock = createFetchMock([
        {
          match: () => true,
          respond: (request) =>
            new URL(request.url).searchParams.get('type') === 'A'
              ? Response.json({ Status: 0 })
              : new Promise<Response>((_, reject) =>
                  request.signal.addEventListener('abort', () => reject(request.signal.reason), {
                    once: true,
                  }),
                ),
        },
      ]);
      mock.install();
      try {
        const pending = runToolContract(whoisGetDns, {
          domain: 'example.com',
          types: partial ? ['A', 'HTTPS'] : ['HTTPS'],
        });
        await vi.runAllTimersAsync();
        const result = await pending;
        expect(mock.calls).toHaveLength(partial ? 7 : 6);
        const failure = { type: 'HTTPS', resolver: 'nextdns', retryable: true };
        if (partial) {
          expect(result.structuredContent).toMatchObject({
            query_sources: [{ type: 'A' }],
            failed_queries: [failure],
          });
          expect(result.structuredContent).not.toHaveProperty('failed_queries.0.status');
        } else {
          expect(result.structuredContent).toMatchObject({
            error: {
              code: -32004,
              data: {
                ...failure,
                reason: 'dns_response_failed',
                recovery: { hint: expect.stringContaining('Retry') },
              },
            },
          });
          expect(result.structuredContent).not.toHaveProperty('error.data.status');
          expect(textOf(result)).toContain('Recovery:');
        }
        expect(textOf(result)).toContain('timed out');
      } finally {
        mock.restore();
      }
    },
  );
  it.each([
    ['syntax', () => new Response('{secret-body')],
    ['missing status', () => Response.json({ Reply: 'secret-body' })],
    ['invalid status', () => Response.json({ Status: -1 })],
    [
      'invalid TTL',
      () =>
        Response.json({
          Status: 0,
          Answer: [{ type: 1, name: 'example.com', TTL: -1, data: '192.0.2.1' }],
        }),
    ],
    ['invalid envelope', () => Response.json({ Status: 0, TC: 'no' })],
    ['invalid array', () => Response.json({ Status: 0, Answer: {} })],
    ['partial record', () => Response.json({ Status: 0, Answer: [{ type: 1 }] })],
    ['invalid type', () => Response.json({ Status: 0, Answer: [{ type: '1' }] })],
    ['null row', () => Response.json({ Status: 0, Answer: [null] })],
  ] as const)('preserves a validation diagnosis through fallback with %s', async (_, response) => {
    vi.useFakeTimers();
    http = upstream({
      dns: (_type, url) =>
        url.hostname === 'cloudflare-dns.com'
          ? Response.json({ Status: 2, Comment: 'EDE(8): expired' })
          : response(),
    });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(http.calls).toHaveLength(2);
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'dns_response_failed',
          type: 'A',
          resolver: 'nextdns',
          retryable: false,
          extended_errors: [{ resolver: 'cloudflare', code: 8, text: 'expired' }],
          recovery: { hint: expect.stringContaining('DNSKEY') },
        },
      },
    });
    expect(textOf(result)).toContain('cloudflare EDE(8): expired');
    expect(textOf(result)).toContain('malformed');
    expect(JSON.stringify(result)).not.toContain('secret-body');
  });

  it('does not invent a CAA status or retry corrupt JSON', async () => {
    vi.useFakeTimers();
    http = upstream({ dns: () => new Response('secret-body') });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['CAA'] });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(http.calls).toHaveLength(1);
    expect(result.structuredContent).not.toHaveProperty('error.data.status');
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'dns_response_failed',
          type: 'CAA',
          resolver: 'nextdns',
          retryable: false,
        },
      },
    });
    expect(textOf(result)).toContain('Recovery:');
    expect(JSON.stringify(result)).not.toContain('secret-body');
  });

  it('keeps a slower validation failure ahead of generic CAA and breaks ties in request order', async () => {
    vi.useFakeTimers();
    const release = Promise.withResolvers<void>();
    http = upstream({
      dns: async (type, url) => {
        if (type === 'A') await release.promise;
        if (type === 'MX' && url.hostname === 'dns.nextdns.io') release.resolve();
        return url.hostname === 'cloudflare-dns.com'
          ? Response.json({ Status: 2, Comment: 'EDE(8): expired' })
          : new Response('not json');
      },
    });
    const pending = runToolContract(whoisGetDns, {
      domain: 'broken.com',
      types: ['CAA', 'A', 'MX', 'A', 'CNAME'],
    });
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(result.structuredContent).toMatchObject({
      error: { data: { type: 'A', retryable: false } },
    });
    expect(textOf(result)).toContain('DNS A query via nextdns');
    expect(textOf(result)).toContain('EDE(8): expired');
    expect(http.calls).toHaveLength(7);
  });

  it('retains prior resolver detail in failed PTR data without parser output', async () => {
    vi.useFakeTimers();
    http = upstream({
      dns: (_type, url) =>
        url.hostname === 'cloudflare-dns.com'
          ? Response.json({ Status: 2, Comment: 'EDE(8): bad' })
          : new Response('secret-body'),
    });
    const pending = new DohService().ptrLookup('8.9.9.9.in-addr.arpa', createMockContext());
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(result).toMatchObject({
      ptr_status: 'failed',
      ptr_source_error: expect.stringContaining('EDE(8): bad'),
    });
    expect(JSON.stringify(result)).not.toContain('secret-body');
  });
});

describe('DoH retry and terminal paths', () => {
  it('exhausts primary retries, then consumes the third fallback attempt', async () => {
    vi.useFakeTimers();
    let fallbackAttempts = 0;
    http = upstream({
      dns: (_type, url) => {
        if (url.hostname === 'cloudflare-dns.com' || ++fallbackAttempts < 3)
          return new Response(null, { status: 503 });
        return Response.json({ Status: 0 });
      },
    });
    const resultPromise = runToolContract(whoisGetDns, { domain: 'example.com', types: ['MX'] });
    await vi.runAllTimersAsync();
    const result = await resultPromise;
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      source: 'nextdns',
      records: [],
      query_sources: [{ type: 'MX', source: 'nextdns' }],
    });
    expect(textOf(result)).toContain('MX: nextdns');
    expect(http.calls.map((call) => new URL(call.request.url).hostname)).toEqual([
      'cloudflare-dns.com',
      'cloudflare-dns.com',
      'cloudflare-dns.com',
      'dns.nextdns.io',
      'dns.nextdns.io',
      'dns.nextdns.io',
    ]);
  });
  it('consumes a successful primary retry without falling back', async () => {
    vi.useFakeTimers();
    let attempts = 0;
    http = upstream({
      dns: () =>
        ++attempts < 3 ? new Response(null, { status: 503 }) : Response.json({ Status: 0 }),
    });
    const pending = runToolContract(whoisGetDns, { domain: 'example.com', types: ['A'] });
    await vi.runAllTimersAsync();
    expect((await pending).structuredContent).toMatchObject({
      query_sources: [{ type: 'A', source: 'cloudflare' }],
    });
    expect(http.calls).toHaveLength(3);
  });
  it.each(['A', 'CAA'] as const)(
    'preserves terminal failure for %s without fabricated sources',
    async (type) => {
      http = upstream({ dns: () => new Response(null, { status: 400 }) });
      const result = await runToolContract(whoisGetDns, { domain: 'example.com', types: [type] });
      expect(result.isError).toBe(true);
      expect(result.structuredContent).not.toHaveProperty('source');
      expect(result.structuredContent).not.toHaveProperty('query_sources');
      expect(http.calls).toHaveLength(type === 'CAA' ? 1 : 2);
      if (type === 'CAA')
        expect(
          http.calls.every((call) => new URL(call.request.url).hostname === 'dns.nextdns.io'),
        ).toBe(true);
    },
  );
});
