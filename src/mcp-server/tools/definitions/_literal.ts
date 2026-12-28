/**
 * @fileoverview Literal provider values for Markdown presentation without whitespace normalization.
 * @module mcp-server/tools/definitions/_literal
 */

/** A longer fence keeps embedded backticks inside the literal block. */
export function fencedLiteral(value: string): string {
  let longestRun = 0;
  for (const run of value.matchAll(/`+/g)) longestRun = Math.max(longestRun, run[0].length);
  const fence = '`'.repeat(Math.max(3, longestRun + 1));
  return `${fence}\n${value}\n${fence}`;
}

/** Group only adjacent records with identical presentation metadata. A multiline value owns its fence. */
export function formatTxt(
  records: readonly { name: string | undefined; ttl?: number; data: string }[],
): string[] {
  const lines: string[] = [];
  let offset = 0;
  for (let first = records[offset]; first; first = records[offset]) {
    const values = [first.data];
    offset++;
    if (!/[\r\n]/.test(first.data)) {
      for (let next = records[offset]; next; next = records[offset]) {
        if (first.name !== next.name || first.ttl !== next.ttl || /[\r\n]/.test(next.data)) break;
        values.push(next.data);
        offset++;
      }
    }
    const owner = first.name === undefined ? '' : literal(first.name);
    const label =
      first.ttl === undefined ? `**TXT:** ${owner}` : `- name: ${owner} | TTL: ${first.ttl}s`;
    lines.push(`${label} | values: ${values.length}`, fencedLiteral(values.join('\n')));
  }
  return lines;
}

/** Keep ordinary text compact; fence values whose punctuation or spacing Markdown can reinterpret. */
export function literal(value: string): string {
  let needsFence = value.length === 0;
  for (let index = 0; index < value.length; index++) {
    const char = value.charAt(index);
    if (
      '`\\*_[]<>|&~'.includes(char) ||
      char === '\n' ||
      char === '\r' ||
      char === '\t' ||
      (char === ' ' && (index === 0 || index === value.length - 1 || value[index - 1] === ' '))
    ) {
      needsFence = true;
      break;
    }
  }
  return needsFence ? `\n${fencedLiteral(value)}\n` : value;
}
