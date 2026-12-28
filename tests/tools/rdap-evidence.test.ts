/**
 * @fileoverview Registration contacts and allocation bounds through the RDAP HTTP boundary.
 * @module tests/tools/rdap-evidence.test
 */
import { createFetchMock, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { whoisCheckAvailability } from '@/mcp-server/tools/definitions/whois-check-availability.tool.js';
import { whoisGetDossier } from '@/mcp-server/tools/definitions/whois-get-dossier.tool.js';
import { whoisLookupDomain } from '@/mcp-server/tools/definitions/whois-lookup-domain.tool.js';
import { whoisLookupIp } from '@/mcp-server/tools/definitions/whois-lookup-ip.tool.js';
import * as rdap from '@/services/rdap/rdap-service.js';
import { textOf, upstream } from '../helpers/upstream.js';

let http: ReturnType<typeof createFetchMock>;
afterEach(() => {
  http.restore();
  vi.restoreAllMocks();
});

const domain = 'example.com';
const referral = 'https://8.8.8.8/domain/example.com';

function entity(role: string, rows: unknown[], entities: unknown[] = []) {
  return { roles: [role], vcardArray: ['vcard', rows], entities };
}

function registry(contacts: unknown[], detail?: Response) {
  vi.spyOn(rdap, 'getRdapService').mockReturnValue(new rdap.RdapService());
  http = createFetchMock([
    {
      match: 'https://data.iana.org/rdap/dns.json',
      respond: Response.json({ services: [[['com'], ['https://rdap.test']]] }),
    },
    {
      match: 'https://rdap.test/domain/example.com',
      respond: Response.json({
        ldhName: domain,
        links: detail ? [{ rel: 'related', type: 'application/rdap+json', href: referral }] : [],
        entities: [
          entity('abuse', [['email', {}, 'text', 'other@example.com']]),
          entity('registrar', [['fn', {}, 'text', 'Sponsor']], contacts),
          entity('registrant', [['adr', { cc: 'GB' }, 'text', ['', '', '', '', 'London', '', '']]]),
        ],
      }),
    },
    ...(detail ? [{ match: referral, respond: detail }] : []),
  ]);
  http.install();
}

it('keeps availability scoped to registry status even when contact data is public', async () => {
  registry([entity('abuse', [['email', {}, 'text', 'abuse@example.com']])]);
  const result = await runToolContract(whoisCheckAvailability, { domain });
  expect(result.structuredContent).toMatchObject({
    registration_status: 'registered',
    registrar: 'Sponsor',
  });
  expect(result.structuredContent).not.toHaveProperty('registrar_abuse_email');
  expect(textOf(result)).not.toContain('abuse@example.com');
  expect(http.calls).toHaveLength(2);
});

it('queries the supplied host for RDAP, PTR and routing regardless of the CIDR boundary', async () => {
  http = upstream({
    rdap: () => Response.json({ startAddress: '8.8.8.0', endAddress: '8.8.8.255' }),
  });
  const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8/22', include_routing: true });
  expect(result.structuredContent).toMatchObject({
    ip: '8.8.8.8/22',
    routing: { status: 'found', prefix: '8.8.8.0/24' },
  });
  expect(http.calls.map((c) => c.request.url)).toEqual([
    'https://data.iana.org/rdap/ipv4.json',
    'https://rdap.test/ip/8.8.8.8',
    'https://cloudflare-dns.com/dns-query?name=8.8.8.8.in-addr.arpa&type=PTR',
    'https://stat.ripe.net/data/network-info/data.json?resource=8.8.8.8',
  ]);
  expect(result.structuredContent).toMatchObject({
    covers_query: false,
    uncovered_ranges: [{ start_address: '8.8.9.0', end_address: '8.8.11.255' }],
  });
  expect(textOf(result)).toContain('8.8.9.0 — 8.8.11.255');
});

describe('registrar evidence', () => {
  it.each([
    ['abuse@example..com', 'tel:+1;ext=BAD'],
    ['.desk@example.net', 'tel:+1;ext='],
    ['desk.@example.net', 'tel:+1;ext=1;EXT=2'],
    ['desk..x@example.net', 'tel:+1;ext=1;isub=A'],
    ['abuse@-bad.example', 'tel:+1;phone-context=example.com'],
    ['abuse@bad_.example', 'tel:*1;phone-context=bad..example'],
    ['desk@host', 'tel:+1;route=%ZZ'],
    ['<desk@example.org>', 'tel:+1;=bad'],
    ['broken@.net', 'tel:+1;isub='],
    ['desk@example.net.', 'tel:+1;context=two words'],
  ])('skips malformed %s and %s before a second desk', async (email, phone) => {
    http = upstream({
      rdap: () =>
        Response.json({
          ldhName: domain,
          entities: [
            entity(
              'registrar',
              [],
              [
                entity('abuse', [
                  ['email', {}, 'text', email],
                  ['tel', {}, 'uri', phone],
                ]),
                entity(
                  'technical',
                  [],
                  [
                    entity('abuse', [
                      ['email', {}, 'text', 'desk@example.com'],
                      ['tel', {}, 'uri', 'tel:+1.8005551000'],
                    ]),
                  ],
                ),
              ],
            ),
          ],
        }),
    });
    for (const tool of [whoisLookupDomain, whoisGetDossier]) {
      const result = await runToolContract(tool, { domain });
      expect(result.structuredContent).toMatchObject({
        registrar_abuse_email: 'desk@example.com',
        registrar_abuse_phone: 'tel:+1.8005551000',
      });
      expect(textOf(result)).toContain('desk@example.com');
      expect(textOf(result)).toContain('tel:+1.8005551000');
      expect(textOf(result)).not.toContain(email);
      expect(textOf(result)).not.toContain(phone);
    }
    expect(http.calls).toHaveLength(8);
  });
  it.each([
    ['信箱+abuse@bücher.example', 'tel:+49.1234;ext=12-34;route=local%20line'],
    ['security.desk+reports@example.co.uk', 'tel:123;isub=a%20b;phone-context=+44'],
    ['desk@xn--bcher-kva.example', '+33 (0)1 23 45 67 89'],
    ['"abuse desk"@example.org', '+1 (212) 555-0100 ext. 42'],
    ['desk@example.org', 'tel:*12#;ext=3;phone-context=example.org;tag'],
  ])('preserves public contact %s and %s', async (email, phone) => {
    registry([
      entity('abuse', [
        ['email', {}, 'text', email],
        ['tel', {}, 'text', phone],
      ]),
    ]);
    const result = await runToolContract(whoisLookupDomain, { domain });
    expect(result.structuredContent).toMatchObject({
      registrar_abuse_email: email,
      registrar_abuse_phone: phone,
    });
    expect(textOf(result)).toContain(email);
    expect(textOf(result)).toContain(phone);
  });

  it('uses the first public value for each field within the selected registrar', async () => {
    registry([
      entity(
        'technical',
        [['email', {}, 'text', 'technical@example.com']],
        [
          entity('abuse', [
            ['tel', {}, 'uri', 'tel:'],
            ['email', {}, 'text', 'REDACTED'],
            ['email', {}, 'text', 'no-address'],
            ['email', { type: ['work'] }, 'text', 'abuse_desk@example.com'],
          ]),
        ],
      ),
      entity('abuse', [
        ['email', {}, 'text', 'later@example.com'],
        ['tel', { type: 'voice' }, 'uri', 'tel:+1.2086851750'],
      ]),
    ]);
    const result = await runToolContract(whoisLookupDomain, { domain });
    expect(result.structuredContent).toMatchObject({
      registrar: 'Sponsor',
      registrar_abuse_email: 'abuse_desk@example.com',
      registrar_abuse_phone: 'tel:+1.2086851750',
    });
    expect(textOf(result)).toContain('abuse_desk@example.com');
    expect(textOf(result)).toContain('tel:+1.2086851750');
    expect(result.structuredContent).not.toHaveProperty('registrar_detail');
    expect(result.structuredContent).toMatchObject({
      registrant_country: 'GB',
      registrant_region: 'London',
    });
    expect(textOf(result)).toContain('Registry Registrant Country:** GB');
    expect(textOf(result)).toContain('Registry Registrant Region:** London');
    expect(http.calls).toHaveLength(2);
  });

  it.each([
    [null, 42],
    ['  ', ''],
    ['NOT DISCLOSED', 'redacted for privacy'],
    ['missing-at', 'no phone'],
    ['bad@@example.org', '123xnot-an-extension'],
  ])('omits unusable contacts %j and %j', async (email, phone) => {
    registry([
      entity('abuse', [
        ['email', {}, 'text', email],
        ['tel', {}, 'text', phone],
      ]),
    ]);
    const result = await runToolContract(whoisLookupDomain, { domain, include_registrar: true });
    expect(result.structuredContent).toMatchObject({ registrar_detail: { status: 'no_referral' } });
    expect(result.structuredContent).not.toHaveProperty('registrar_abuse_email');
    expect(result.structuredContent).not.toHaveProperty('registrar_abuse_phone');
    expect(textOf(result)).not.toContain('Registrar Abuse');
  });

  it.each([
    'tel:+1(212)555-0100;ext=42',
    'tel:*123#;phone-context=example.org',
    'tel:8887802723',
    '+44 20 0000 0000 x12',
  ])('preserves a registrar phone %s', async (phone) => {
    registry([entity('abuse', [['tel', { type: ['voice'] }, 'uri', phone]])]);
    const result = await runToolContract(whoisLookupDomain, { domain });
    expect(result.structuredContent).toHaveProperty('registrar_abuse_phone', phone);
    expect(textOf(result)).toContain(phone);
  });

  it.each([
    [{ cc: 'US' }, 'CA', { registrant_country: 'US', registrant_region: 'CA' }],
    [
      { cc: ['', 'BE'] },
      ['REDACTED', 'Bruxelles'],
      { registrant_country: 'BE', registrant_region: 'Bruxelles' },
    ],
    [{ CC: 'DE' }, 'DATA REDACTED', { registrant_country: 'DE' }],
    [{ cc: 'not disclosed' }, ['', 'Québec'], { registrant_region: 'Québec' }],
    [{ cc: 'XYZ' }, '**Ontario**', { registrant_region: '**Ontario**' }],
    [null, '  ', {}],
  ] as const)(
    'keeps only public registrant address components %j %j',
    async (params, region, expected) => {
      registry(
        [entity('abuse', [['email', {}, 'text', 'desk@example.com']])],
        Response.json({
          objectClassName: 'domain',
          ldhName: domain,
          entities: [
            entity(
              'registrar',
              [['adr', { cc: 'FR' }, 'text', ['', '', '', '', 'Paris', '', '']]],
              [
                entity('registrant', [
                  ['fn', {}, 'text', 'REDACTED REGISTRANT'],
                  ['adr', {}, 'text', 'not structured'],
                  ['adr', params, 'text', ['', '', 'REDACTED', '', region, '', 'France']],
                ]),
                entity('abuse', [['tel', {}, 'text', '+1 555 555 5555']]),
              ],
            ),
          ],
        }),
      );
      const result = await runToolContract(whoisLookupDomain, { domain, include_registrar: true });
      expect(result.structuredContent).toHaveProperty('registrar_detail', {
        status: 'found',
        source: referral,
        registrant_redacted: true,
        ...expected,
      });
      expect(result.structuredContent).toHaveProperty('registrar_abuse_email', 'desk@example.com');
      expect(result.structuredContent).not.toHaveProperty('registrar_abuse_phone');
      expect(result.structuredContent).toMatchObject({
        registrant_country: 'GB',
        registrant_region: 'London',
      });
      const text = textOf(result);
      for (const value of Object.values(expected)) expect(text).toContain(value);
      expect(text).not.toContain('Paris');
      expect(http.calls).toHaveLength(3);
    },
  );

  it('keeps a bare phone when the optional referral fails', async () => {
    registry(
      [entity('abuse', [['tel', {}, 'text', '+1 555 555 5555']])],
      new Response(null, { status: 503 }),
    );
    const result = await runToolContract(whoisLookupDomain, { domain, include_registrar: true });
    expect(result.structuredContent).toMatchObject({
      registrar_abuse_phone: '+1 555 555 5555',
      registrar_detail: { status: 'failed' },
    });
    expect(textOf(result)).toContain('+1 555 555 5555');
    expect(http.calls).toHaveLength(3);
  });
});

describe('CIDR coverage', () => {
  it.each([
    ['8.8.8.8/025', '8.8.8.0', '8.8.8.255'],
    ['8.8.8.8/32', '8.8.8.8', '8.8.8.8'],
    ['::ffff:8.8.8.8/120', '8.8.8.0', '8.8.8.255'],
    ['2001:db8::1/128', '2001:db8::1', '2001:db8::1'],
    ['2001:db8::192.0.2.1/64', '2001:db8::', '2001:db8::ffff:ffff:ffff:ffff'],
  ])('covers all of %s', async (ip, startAddress, endAddress) => {
    http = upstream({ rdap: () => Response.json({ startAddress, endAddress }) });
    const result = await runToolContract(whoisLookupIp, { ip });
    expect(result.structuredContent).toMatchObject({ ip, covers_query: true, cidrs: [] });
    expect(result.structuredContent).not.toHaveProperty('uncovered_ranges');
    expect(textOf(result)).toContain('Covers Query:** Yes');
    expect(http.calls).toHaveLength(3);
  });
  it.each([
    [
      '8.8.8.8/24',
      '8.8.8.4',
      '8.8.8.15',
      [
        ['8.8.8.0', '8.8.8.3'],
        ['8.8.8.16', '8.8.8.255'],
      ],
    ],
    [
      '8.8.8.8/0',
      '8.8.8.0',
      '8.8.8.255',
      [
        ['0.0.0.0', '8.8.7.255'],
        ['8.8.9.0', '255.255.255.255'],
      ],
    ],
    ['8.8.8.8/24', '8.8.9.0', '8.8.9.255', [['8.8.8.0', '8.8.8.255']]],
    ['8.8.8.8/24', '8.8.7.0', '8.8.7.255', [['8.8.8.0', '8.8.8.255']]],
    ['2001:db8::8/124', '2001:db8::8', '2001:db8::f', [['2001:db8::', '2001:db8::7']]],
    ['2001:db8::1/0', '::1', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', [['::', '::']]],
    [
      '0:0:0:0:0:ffff:808:808/95',
      '8.8.8.0',
      '8.8.8.255',
      [
        ['::fffe:0:0', '::ffff:8.8.7.255'],
        ['::ffff:8.8.9.0', '::ffff:255.255.255.255'],
      ],
    ],
  ] as const)(
    'lists exactly the uncovered intervals of %s',
    async (ip, startAddress, endAddress, gaps) => {
      http = upstream({ rdap: () => Response.json({ startAddress, endAddress }) });
      const result = await runToolContract(whoisLookupIp, { ip });
      expect(result.structuredContent).toHaveProperty('covers_query', false);
      expect(result.structuredContent).toHaveProperty(
        'uncovered_ranges',
        gaps.map(([start_address, end_address]) => ({ start_address, end_address })),
      );
      expect(textOf(result)).toContain('Covers Query:** No');
      for (const [a, b] of gaps) expect(textOf(result)).toContain(`${a} — ${b}`);
    },
  );
  it.each([
    {},
    { startAddress: '8.8.8.0' },
    { endAddress: '8.8.8.255' },
    { startAddress: '8.8.8.0/24', endAddress: '8.8.8.255' },
    { startAddress: '8.8.8.255', endAddress: '8.8.8.0' },
    { startAddress: '8.8.8.0', endAddress: '::1' },
    { startAddress: '::', endAddress: '::1' },
    { startAddress: null, endAddress: 42 },
  ])('withholds a verdict for %j even with a provider prefix', async (bounds) => {
    http = upstream({
      rdap: () => Response.json({ ...bounds, cidr0_cidrs: [{ v4prefix: '8.8.8.0', length: 24 }] }),
    });
    const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8/24' });
    expect(result.structuredContent).toMatchObject({ covers_query: null, cidr: '8.8.8.0/24' });
    expect(result.structuredContent).not.toHaveProperty('uncovered_ranges');
    expect(textOf(result)).toContain('Covers Query:** Unknown');
  });
  it.each([{ startAddress: '8.8.8.0' }, { endAddress: '8.8.8.255' }])(
    'shows a lone bound %j for a bare IP',
    async (bounds) => {
      http = upstream({ rdap: () => Response.json(bounds) });
      const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8' });
      expect(result.structuredContent).not.toHaveProperty('covers_query');
      expect(result.structuredContent).not.toHaveProperty('uncovered_ranges');
      expect(textOf(result)).not.toContain('Covers Query');
      expect(textOf(result)).toContain(Object.values(bounds)[0]);
    },
  );
});
