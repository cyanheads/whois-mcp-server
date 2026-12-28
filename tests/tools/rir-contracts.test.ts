/**
 * @fileoverview Regional registry evidence through the public IP and ASN contracts.
 * @module tests/tools/rir-contracts.test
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
});

function registry(host: string, fields: object = {}) {
  http = upstream({
    rdap: () =>
      Response.json({
        links: host ? [{ rel: 'self', href: `https://${host}/object` }] : [],
        ...fields,
      }),
  });
}

function card(roles: string[], ...rows: unknown[][]) {
  return { roles, vcardArray: ['vcard', rows] };
}

describe('RIR attribution', () => {
  it.each([
    ['rdap.registro.br', 'LACNIC'],
    ['REGISTRO.BR.', 'LACNIC'],
    ['rdap.lacnic.net', 'LACNIC'],
    ['rdap.arin.net', 'ARIN'],
    ['rdap.db.ripe.net', 'RIPE'],
    ['krnic.rdap.apnic.net', 'APNIC'],
    ['rdap.afrinic.net', 'AFRINIC'],
  ])('matches %s on both lookup surfaces', async (host, rir) => {
    registry(host);
    const ip = await runToolContract(whoisLookupIp, { ip: '200.160.2.3' });
    const asn = await runToolContract(whoisLookupAsn, { asn: 'AS28573' });
    expect(ip.structuredContent).toHaveProperty('rdap_source', rir);
    expect(asn.structuredContent).toHaveProperty('rir', rir);
    for (const response of [ip, asn]) expect(textOf(response)).toContain(rir);
  });
  it.each(['notregistro.br', 'registro.br.example', 'other.example/registro.br', ''])(
    'leaves %s unattributed',
    async (host) => {
      registry(host, { country: 'BR' });
      const result = await runToolContract(whoisLookupAsn, { asn: 'AS28573' });
      expect(result.structuredContent).toEqual({ asn: 'AS28573', country: 'BR' });
      expect(textOf(result)).not.toContain('LACNIC');
    },
  );
});

describe('RIR abuse selection', () => {
  it.each([false, true])(
    'uses later APNIC evidence before selection with include_contacts=%s',
    async (include_contacts) => {
      const desk = {
        handle: 'A',
        ...card(
          ['abuse'],
          ['email', {}, 'text', 'bad@isp.com'],
          ['email', {}, 'text', 'good@isp.com'],
        ),
      };
      registry('rdap.apnic.net', {
        entities: [
          desk,
          card(['abuse'], ['email', {}, 'text', 'other@isp.com']),
          {
            roles: ['registrant'],
            entities: [{ ...desk, remarks: [{ description: ['bad@isp.com is invalid'] }] }],
          },
        ],
      });
      const result = await runToolContract(whoisLookupAsn, { asn: 'AS12345', include_contacts });
      expect(result.structuredContent).toHaveProperty('abuse_email', 'good@isp.com');
      expect(result.structuredContent).not.toHaveProperty('abuse_email_status');
      expect(textOf(result)).toContain('Abuse Email:** good@isp.com');
      if (include_contacts)
        expect(result.structuredContent).toHaveProperty('contacts.0.email_statuses', [
          { email: 'bad@isp.com', status: 'invalid', note: 'bad@isp.com is invalid' },
        ]);
      else expect(textOf(result)).not.toContain('bad@isp.com');
    },
  );

  it.each([false, true])(
    'applies ARIN contact evidence without promoting a technical mailbox with include_contacts=%s',
    async (include_contacts) => {
      const note = 'No response since 2022-10-22';
      registry('rdap.arin.net', {
        entities: [
          { handle: 'A', ...card(['technical'], ['email', {}, 'text', 'tech@example.org']) },
          {
            handle: 'A',
            ...card(['abuse'], ['email', {}, 'text', 'abuse@example.org']),
            status: ['validated'],
          },
          {
            handle: 'A',
            roles: ['technical'],
            remarks: [{ title: 'Unvalidated POC', description: [note] }],
          },
        ],
      });
      const result = await runToolContract(whoisLookupIp, { ip: '8.8.8.8', include_contacts });
      expect(result.structuredContent).toMatchObject({
        abuse_email: 'abuse@example.org',
        abuse_email_status: 'unvalidated',
        abuse_note: note,
      });
      expect(textOf(result)).toContain(note);
      if (include_contacts)
        expect(result.structuredContent).toHaveProperty('contacts.0.status', 'unvalidated');
      else expect(textOf(result)).not.toContain('tech@example.org');
    },
  );
  it('retains the first invalid abuse mailbox when only a technical address remains usable', async () => {
    registry('rdap.apnic.net', {
      entities: [
        { handle: 'A', ...card(['abuse'], ['email', {}, 'text', 'bad@example.org']) },
        {
          handle: 'A',
          ...card(['technical'], ['email', {}, 'text', 'tech@example.org']),
          remarks: [{ description: ['bad@example.org is invalid'] }],
        },
      ],
    });
    const result = await runToolContract(whoisLookupIp, { ip: '1.1.1.1', include_contacts: true });
    expect(result.structuredContent).toMatchObject({
      abuse_email: 'bad@example.org',
      abuse_email_status: 'invalid',
      contacts: [{ email_statuses: [{ email: 'bad@example.org', status: 'invalid' }] }],
    });
  });
  it.each([
    ['A', 'B'],
    [undefined, undefined],
    [' ', ' '],
  ])('keeps independent cards %j and %j separate', async (first, second) => {
    const mailbox = card(['abuse'], ['email', {}, 'text', 'desk@example.org']);
    registry('rdap.apnic.net', {
      entities: [
        { ...mailbox, handle: first },
        { ...mailbox, handle: second, remarks: [{ description: ['desk@example.org is invalid'] }] },
      ],
    });
    const result = await runToolContract(whoisLookupAsn, {
      asn: 'AS12345',
      include_contacts: true,
    });
    expect(result.structuredContent).toHaveProperty('abuse_email', 'desk@example.org');
    expect(result.structuredContent).not.toHaveProperty('abuse_email_status');
    expect(result.structuredContent).not.toHaveProperty('contacts.0.status');
    expect(result.structuredContent).toHaveProperty('contacts.1.status', 'invalid');
  });
  it('prefers a usable nested mailbox over invalid and placeholder values', async () => {
    const note = 'desk@example.org was validated on 2026-02-01';
    registry('rdap.apnic.net', {
      entities: [
        card(['technical'], ['email', {}, 'text', 'tech@example.org']),
        {
          roles: ['registrant'],
          entities: [
            {
              entities: [
                {
                  ...card(
                    ['abuse'],
                    ...[' ', 'REDACTED', 'invalid@example.org', 'desk@example.org'].map((value) => [
                      'email',
                      {},
                      'text',
                      value,
                    ]),
                  ),
                  remarks: [
                    { title: 'remarks', description: ['invalid@example.org is invalid'] },
                    { title: 'remarks', description: [note] },
                  ],
                },
              ],
            },
          ],
        },
      ],
    });
    const result = await runToolContract(whoisLookupAsn, { asn: 'AS4134' });
    expect(result.structuredContent).toMatchObject({
      abuse_email: 'desk@example.org',
      abuse_email_status: 'validated',
      abuse_note: note,
    });
    expect(textOf(result)).toContain(note);
    expect(http.calls).toHaveLength(2);
  });
  it('retains the first invalid mailbox and full original remark when all are invalid', async () => {
    const description = [
      'Ask **tech-c**',
      '',
      'first@example.org is invalid',
      'second@example.org is invalid',
    ];
    registry('rdap.apnic.net', {
      entities: [
        {
          ...card(
            ['abuse'],
            ['email', {}, 'text', 'first@example.org'],
            ['email', {}, 'text', 'second@example.org'],
          ),
          remarks: [{ title: 'remarks', description }],
        },
      ],
    });
    const result = await runToolContract(whoisLookupIp, { ip: '114.114.114.114' });
    expect(result.structuredContent).toMatchObject({
      abuse_email: 'first@example.org',
      abuse_email_status: 'invalid',
      abuse_note: description.join('\n'),
    });
    expect(textOf(result)).toContain(description.join('\n'));
  });
});

describe('special-purpose ASNs', () => {
  it.each([
    [23456, 'AS_TRANS'],
    [64496, 'documentation'],
    [64511, 'documentation'],
    [64512, 'private use'],
    [65534, 'private use'],
    [65535, 'last'],
    [65536, 'documentation'],
    [65551, 'documentation'],
    [4200000000, 'private use'],
    [4294967294, 'private use'],
    [4294967295, 'last'],
  ] as const)('rejects AS%i before bootstrap or optional work', async (n, purpose) => {
    http = upstream();
    for (const asn of [
      String(n),
      `+${n}`,
      `AS${n}`,
      `as ${n}`,
      `aS\t+00${n}`,
      `\nAs +${'0'.repeat(1000)}${n}\n`,
    ]) {
      const result = await runToolContract(whoisLookupAsn, { asn });
      expect(result.structuredContent).toMatchObject({
        error: {
          message: expect.stringContaining(purpose),
          data: {
            reason: 'reserved_asn',
            retryable: false,
            recovery: { hint: expect.any(String) },
          },
        },
      });
      expect(textOf(result)).toContain(purpose);
      expect(textOf(result)).toContain('Recovery:');
    }
    expect(http.calls).toHaveLength(0);
  });
});

describe('optional regional contacts', () => {
  it('keeps POC evidence with its contact and combines repeated roles under one handle', async () => {
    const note = 'No response since 2022-10-22';
    registry('rdap.arin.net', {
      entities: [
        {
          roles: ['registrant'],
          entities: [
            {
              handle: 'UWSO-ARIN',
              ...card(
                ['abuse'],
                ['email', {}, 'text', 'abuse@uw.edu'],
                ['email', {}, 'text', 'security@uw.edu'],
                ['tel', {}, 'uri', 'tel:+12065550100'],
              ),
              remarks: [
                { title: 'Registration Comments', description: ['not evidence'] },
                { title: 'Unvalidated POC', description: [note] },
              ],
            },
            {
              handle: 'UWSO-ARIN',
              ...card(
                ['technical', 'abuse'],
                ['fn', {}, 'text', '**Desk**'],
                ['kind', {}, 'text', 'group'],
                ['email', {}, 'text', 'abuse@uw.edu'],
                ['tel', {}, 'uri', 'tel:+12065550100'],
              ),
            },
          ],
        },
      ],
    });
    for (const option of [{}, { include_contacts: false }, { include_contacts: true }]) {
      const result = await runToolContract(whoisLookupIp, {
        ip: '8.8.8.8/24',
        include_routing: true,
        ...option,
      });
      expect(result.structuredContent).toMatchObject({
        routing: { status: 'found' },
        abuse_email: 'abuse@uw.edu',
        abuse_email_status: 'unvalidated',
        abuse_note: note,
      });
      if (option.include_contacts) {
        expect(result.structuredContent).toHaveProperty('contacts', [
          {
            handle: 'UWSO-ARIN',
            roles: ['abuse', 'technical'],
            name: '**Desk**',
            kind: 'group',
            emails: ['abuse@uw.edu', 'security@uw.edu'],
            phones: ['tel:+12065550100'],
            status: 'unvalidated',
            note,
          },
        ]);
        for (const text of [
          'UWSO-ARIN',
          'technical',
          '**Desk**',
          'security@uw.edu',
          'tel:+12065550100',
          'unvalidated',
          note,
        ])
          expect(textOf(result)).toContain(text);
      } else {
        expect(result.structuredContent).not.toHaveProperty('contacts');
        expect(textOf(result)).not.toContain('security@uw.edu');
      }
      expect(textOf(result)).not.toContain('not evidence');
    }
    expect(http.calls).toHaveLength(10);
  });
  it('associates distinct validity statements with their own mailbox only', async () => {
    const invalid = 'bad@example.org is invalid';
    const valid = 'good@example.org was validated on 2025-01-07';
    registry('rdap.apnic.net', {
      entities: [
        {
          ...card(
            ['abuse'],
            ...['bad', 'good', 'unspecified'].map((name) => [
              'email',
              {},
              'text',
              `${name}@example.org`,
            ]),
          ),
          remarks: [{ description: [invalid] }, { description: [valid] }],
        },
      ],
    });
    const result = await runToolContract(whoisLookupAsn, { asn: 'AS4134', include_contacts: true });
    expect(result.structuredContent).toMatchObject({
      abuse_email: 'good@example.org',
      abuse_email_status: 'validated',
      abuse_note: valid,
      contacts: [
        {
          email_statuses: [
            { email: 'bad@example.org', status: 'invalid', note: invalid },
            { email: 'good@example.org', status: 'validated', note: valid },
          ],
        },
      ],
    });
    expect(result.structuredContent).not.toHaveProperty('contacts.0.status');
    for (const value of [invalid, valid, 'unspecified@example.org'])
      expect(textOf(result)).toContain(value);
  });
  it('does not transfer status to a different mailbox or a different abuse contact', async () => {
    registry('rdap.apnic.net', {
      entities: [
        {
          ...card(['abuse'], ['email', {}, 'text', 'a@example.org']),
          remarks: [{ description: ['a@example.org is invalid'] }],
        },
        {
          ...card(['abuse'], ['email', {}, 'text', 'b@example.org']),
          remarks: [
            {
              description: [
                'ab@example.org is invalid',
                'b@example.org was validated on 2025-13-01',
              ],
            },
          ],
        },
      ],
    });
    const result = await runToolContract(whoisLookupIp, { ip: '1.1.1.1', include_contacts: true });
    expect(result.structuredContent).toHaveProperty('abuse_email', 'b@example.org');
    expect(result.structuredContent).not.toHaveProperty('abuse_email_status');
    expect(result.structuredContent).not.toHaveProperty('abuse_note');
    expect(result.structuredContent).toHaveProperty('contacts.0.status', 'invalid');
    expect(result.structuredContent).not.toHaveProperty('contacts.1.status');
  });
  it('hints only with other contacts and keeps sparse handleless cards separate', async () => {
    registry('rdap.afrinic.net', {
      entities: [
        {
          roles: ['registrant'],
          entities: [{ roles: ['technical'] }, { roles: ['administrative'] }],
        },
        { roles: ['registrant', 'noc'], handle: 'NOC' },
      ],
    });
    const off = await runToolContract(whoisLookupAsn, { asn: 'AS33771' });
    expect(off.structuredContent).toHaveProperty(
      'contacts_hint',
      expect.stringContaining('include_contacts'),
    );
    expect(textOf(off)).toContain('include_contacts');
    const on = await runToolContract(whoisLookupAsn, { asn: 'AS33771', include_contacts: true });
    expect(on.structuredContent).toHaveProperty('contacts', [
      { roles: ['technical'], emails: [], phones: [] },
      { roles: ['administrative'], emails: [], phones: [] },
      { roles: ['registrant', 'noc'], handle: 'NOC', emails: [], phones: [] },
    ]);
    expect(on.structuredContent).not.toHaveProperty('contacts_hint');
    expect(http.calls).toHaveLength(3);
  });
});

describe('registry descriptions and organization addresses', () => {
  it.each([
    ['rdap.apnic.net', 'description'],
    ['krnic.rdap.apnic.net', 'description'],
    ['rdap.db.ripe.net', undefined],
  ])('renders only eligible %s top-level lines', async (host, title) => {
    registry(host!, {
      remarks: [
        { title, description: ['Network', ' ', '**Region**'] },
        { title: 'remarks', description: ['policy'] },
      ],
      entities: [{ roles: ['registrant'], remarks: [{ title, description: ['entity only'] }] }],
    });
    const result = await runToolContract(whoisLookupIp, { ip: '223.5.5.5' });
    expect(result.structuredContent).toHaveProperty('description', 'Network\n**Region**');
    expect(result.structuredContent).not.toHaveProperty('org_name');
    expect(textOf(result)).toContain('Network\n**Region**');
    expect(textOf(result)).not.toContain('policy');
  });
  it.each([
    ['rdap.arin.net', 'Registration Comments'],
    ['rdap.afrinic.net', 'Remark'],
    ['rdap.apnic.net', 'remarks'],
  ])('ignores %s unrelated remarks', async (host, title) => {
    registry(host, { remarks: [{ title, description: ['other'] }] });
    const result = await runToolContract(whoisLookupAsn, { asn: 'AS73', include_contacts: true });
    expect(result.structuredContent).not.toHaveProperty('description');
    expect(result.structuredContent).toHaveProperty('contacts', []);
    expect(textOf(result)).toContain('Registry contacts:** 0');
  });
  it('joins nonempty components of one address on the selected direct organization', async () => {
    registry('rdap.db.ripe.net', {
      remarks: [{ description: ['unrelated'] }],
      entities: [
        card(
          ['registrant'],
          ['kind', {}, 'text', 'individual'],
          ['fn', {}, 'text', 'Maintainer'],
          ['adr', { label: 'Wrong' }, 'text', []],
        ),
        card(
          ['registrant'],
          ['kind', {}, 'text', 'org'],
          ['fn', {}, 'text', 'Org'],
          ['adr', {}, 'text', []],
          ['adr', {}, 'text', ['', ['Building', 'Street'], 'Town']],
          ['adr', { label: 'Later' }, 'text', []],
        ),
      ],
    });
    const result = await runToolContract(whoisLookupAsn, { asn: 'AS24940' });
    expect(result.structuredContent).toEqual({
      rir: 'RIPE',
      asn: 'AS24940',
      org_name: 'Org',
      org_address: 'Building\nStreet\nTown',
    });
    expect(textOf(result)).toContain('Building\nStreet\nTown');
  });
});
