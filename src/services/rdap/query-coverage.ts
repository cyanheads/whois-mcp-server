/**
 * @fileoverview Compare a requested CIDR with the inclusive limits of its lookup record.
 * @module services/rdap/query-coverage
 */

/** Format the low 32 bits of an address, including the tail of a mapped address. */
export function ipv4String(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => (value >> shift) & 255n).join('.');
}

function ipv6String(value: bigint): string {
  if (value >> 32n === 0xffffn) return `::ffff:${ipv4String(value)}`;
  const groups = value
    .toString(16)
    .padStart(32, '0')
    .replace(/.{4}(?!$)/g, '$&:');
  // URL's IPv6 serializer compresses the first longest run of zero groups.
  return new URL(`http://[${groups}]/`).hostname.slice(1, -1);
}

/** The CIDR as supplied, before IPv4-mapped IPv6 is routed to IPv4. */
export interface QueryCidr {
  prefix: number;
  queryValue: bigint;
  width: 32 | 128;
}

/** Both endpoints must already be in the query's address family. */
export function queryCoverage(
  { queryValue, width, prefix }: QueryCidr,
  start: bigint | undefined,
  end: bigint | undefined,
) {
  if (start === undefined || end === undefined || start > end) return { covers_query: null };
  const hostMask = (1n << BigInt(width - prefix)) - 1n;
  const first = queryValue & ~hostMask;
  const last = queryValue | hostMask;
  if (start <= first && end >= last) return { covers_query: true };

  const format = width === 32 ? ipv4String : ipv6String;
  const uncovered_ranges = [];
  if (first < start)
    uncovered_ranges.push({
      start_address: format(first),
      end_address: format(start > last ? last : start - 1n),
    });
  if (last > end)
    uncovered_ranges.push({
      start_address: format(end < first ? first : end + 1n),
      end_address: format(last),
    });
  return { covers_query: false, uncovered_ranges };
}
