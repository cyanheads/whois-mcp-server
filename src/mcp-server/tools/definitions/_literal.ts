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
