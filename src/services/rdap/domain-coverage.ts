/**
 * @fileoverview Verified registry routes and optional IANA evidence for unrouted names.
 * @module services/rdap/domain-coverage
 */
import { createHash } from 'node:crypto';
import { type Context, z } from '@cyanheads/mcp-ts-core';
import { McpError, serviceUnavailable } from '@cyanheads/mcp-ts-core/errors';
import { BoundedCache, fetchWithTimeout } from '@cyanheads/mcp-ts-core/utils';
import { getServerConfig } from '@/config/server-config.js';

const registryBases = new Map([
  ['co', 'https://rdap.registry.co/co'],
  ['de', 'https://rdap.denic.de'],
  ['ch', 'https://rdap.nic.ch'],
  ['li', 'https://rdap.nic.ch'],
  ['gl', 'https://rdap.centralnic.com/gl'],
]);
for (const tld of ['af', 'aw', 'ci', 'ga', 'ki', 'kn', 'mz', 'sb', 'so', 'td']) {
  registryBases.set(tld, `https://rdap.nic.${tld}`);
}

/** Only consult this directory after a successful bootstrap search without a match. */
export function registryBase(tld: string) {
  return registryBases.get(tld);
}

const listUrl = 'https://data.iana.org/TLD/tlds-alpha-by-domain.txt';
const operatorSchema = z.object({
  objectClassName: z.literal('domain'),
  errorCode: z.never().optional(),
  ldhName: z.string(),
  entities: z.array(
    z.object({
      roles: z.array(z.string()),
      vcardArray: z.tuple([z.literal('vcard'), z.array(z.array(z.unknown()))]).optional(),
    }),
  ),
  links: z.array(
    z.object({
      rel: z.string(),
      title: z.string().optional(),
      href: z.string(),
    }),
  ),
});

async function operator(tld: string, ctx: Context, signal: AbortSignal) {
  const response = await fetchWithTimeout(
    `https://rdap.iana.org/domain/${tld}`,
    getServerConfig().rdapTimeoutMs,
    ctx,
    { signal },
  );
  const data = operatorSchema.parse(await response.json());
  const registrant = data.entities.find((entity) => entity.roles.includes('registrant'));
  const name = registrant?.vcardArray?.[1].find(([key]) => key === 'fn')?.[3];
  const href = data.links.find(
    (link) => link.rel === 'related' && link.title === 'Registration URL',
  )?.href;
  const site = href && URL.parse(href);
  if (
    data.ldhName.toLowerCase() !== tld ||
    typeof name !== 'string' ||
    !name.trim() ||
    !site ||
    !['https:', 'http:'].includes(site.protocol) ||
    site.username ||
    site.password ||
    site.search ||
    site.hash
  )
    throw serviceUnavailable('IANA did not return matching registry details.');
  return `Registry for .${tld}: ${name} (${href}).`;
}

/** A valid prefix of the line-oriented list cannot establish a TLD's absence. */
async function loadRoot(ctx: Context, signal: AbortSignal) {
  const timeout = getServerConfig().rdapTimeoutMs;
  const read = async (url: string) =>
    (await fetchWithTimeout(url, timeout, ctx, { signal })).text();
  const [body, checksum] = await Promise.all([read(listUrl), read(`${listUrl}.md5`)]);
  const [header, ...labels] = body.trimEnd().split(/\r?\n/);
  if (
    checksum.trim() !==
      `${createHash('md5').update(body).digest('hex')}  tlds-alpha-by-domain.txt` ||
    !header?.startsWith('# Version ') ||
    !labels.length ||
    !labels.every((label) => /^[A-Z0-9-]{2,63}$/.test(label))
  )
    throw serviceUnavailable('IANA returned an incomplete TLD list.');
  return new Set(labels.map((label) => label.toLowerCase()));
}

/** Cache the operator directory with its root snapshot so retired TLDs cannot accumulate. */
export class DomainCoverage {
  private readonly root: BoundedCache<{ labels: Set<string>; operators: BoundedCache<string> }>;
  private readonly ttlMs: number;

  constructor(ttlMs: number) {
    this.ttlMs = ttlMs;
    this.root = new BoundedCache({ name: 'iana_root', ttlMs, maxBytes: 1024 * 1024 });
  }

  async explain(tld: string, ctx: Context) {
    const signal = AbortSignal.any([
      ctx.signal,
      AbortSignal.timeout(getServerConfig().rdapTimeoutMs),
    ]);
    try {
      const { labels, operators } = await this.root.getOrLoad(
        listUrl,
        async (shared) => {
          const labels = await loadRoot(ctx, shared);
          const operators = new BoundedCache<string>({
            name: 'iana_registry_operators',
            maxEntries: labels.size,
            maxBytes: 1024 * 1024,
            ttlMs: this.ttlMs,
          });
          return { labels, operators };
        },
        { signal },
      );
      if (!labels.has(tld))
        return {
          tld_missing: true as const,
          coverage_note: `.${tld} is not listed in the public DNS root.`,
        };
      const note = await operators.getOrLoad(tld, (shared) => operator(tld, ctx, shared), {
        signal,
      });
      return { coverage_note: note };
    } catch (error) {
      ctx.signal.throwIfAborted();
      if (
        !(
          error instanceof McpError ||
          error instanceof SyntaxError ||
          error instanceof z.ZodError ||
          signal.aborted
        )
      )
        throw error;
      return {};
    }
  }
}
