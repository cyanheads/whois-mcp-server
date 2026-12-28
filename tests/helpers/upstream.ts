/**
 * @fileoverview Strict HTTP fixtures around the real RDAP and DoH services.
 * @module tests/helpers/upstream
 */

import { createFetchMock } from '@cyanheads/mcp-ts-core/testing';
import { vi } from 'vitest';
import * as doh from '@/services/doh/doh-service.js';
import type { DnsRecordType, DohResponse } from '@/services/doh/types.js';
import * as rdap from '@/services/rdap/rdap-service.js';
import * as routing from '@/services/routing/routing-service.js';

/** Install fresh real services and route only their outbound HTTP boundary. */
export function upstream(
  options: {
    dns?: (type: DnsRecordType, url: URL) => Response | Promise<Response>;
    rdap?: (url: URL) => Response;
    coverage?: boolean;
    dnsSuffixes?: string[];
    routing?: (request: Request) => Response | Promise<Response>;
  } = {},
) {
  vi.spyOn(rdap, 'getRdapService').mockReturnValue(new rdap.RdapService());
  vi.spyOn(doh, 'getDohService').mockReturnValue(new doh.DohService());
  vi.spyOn(routing, 'getRoutingService').mockReturnValue(new routing.RoutingService());
  const http = createFetchMock([
    {
      match: (request) => new URL(request.url).hostname === 'stat.ripe.net',
      respond: (request) =>
        options.routing?.(request) ??
        Response.json({ status: 'ok', data: { prefix: '8.8.8.0/24', asns: ['15169'] } }),
    },
    {
      match: (request) => request.url.startsWith('https://data.iana.org/TLD/'),
      respond: () => new Response(null, { status: 503 }),
    },
    {
      match: (request) => request.url.startsWith('https://data.iana.org/rdap/'),
      respond: (request) => {
        const path = new URL(request.url).pathname;
        const ranges = path.endsWith('dns.json')
          ? (options.dnsSuffixes ?? ['com'])
          : path.endsWith('asn.json')
            ? ['1-4294967295']
            : path.endsWith('ipv6.json')
              ? ['::/0']
              : ['0.0.0.0/1', '128.0.0.0/1'];
        return Response.json({
          services: options.coverage === false ? [] : [[ranges, ['https://rdap.test']]],
        });
      },
    },
    {
      match: (request) => new URL(request.url).origin === 'https://rdap.test',
      respond: (request) =>
        options.rdap?.(new URL(request.url)) ??
        Response.json({
          ldhName: 'EXAMPLE.COM',
          name: 'EXAMPLE',
          handle: 'EXAMPLE-HANDLE',
          links: [{ rel: 'self', href: 'https://rdap.arin.net/registry/object' }],
        }),
    },
    {
      match: (request) =>
        ['https://cloudflare-dns.com', 'https://dns.nextdns.io'].includes(
          new URL(request.url).origin,
        ),
      respond: (request) => {
        const url = new URL(request.url);
        return (
          options.dns?.(url.searchParams.get('type') as DnsRecordType, url) ??
          Response.json({ Status: 0 } satisfies DohResponse)
        );
      },
    },
  ]);
  http.install();
  return http;
}

/** Collect every text block in a contract result. */
export function textOf(result: { content: readonly { type: string; text?: unknown }[] }): string {
  return result.content
    .filter((block) => block.type === 'text')
    .map((block) => block.text)
    .join('\n');
}
