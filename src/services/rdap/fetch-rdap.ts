/**
 * @fileoverview HTTP and retry policy for primary RDAP objects.
 * @module services/rdap/fetch-rdap
 */
import type { Context } from '@cyanheads/mcp-ts-core';
import { McpError, rateLimited, serviceUnavailable } from '@cyanheads/mcp-ts-core/errors';
import { defaultIsTransient, fetchWithTimeout, withRetry } from '@cyanheads/mcp-ts-core/utils';
import { getServerConfig } from '@/config/server-config.js';
import { rethrowWithHttpRecovery } from '@/services/http-recovery.js';

function transient(error: unknown): boolean {
  // fetchWithTimeout classifies network and body failures. JSON syntax errors are terminal.
  if (!(error instanceof McpError)) return false;
  const status = error.data?.status;
  // The framework also classifies HTTP 425 as Timeout.
  if (typeof status === 'number' && status < 500 && status !== 408 && status !== 429) return false;
  return defaultIsTransient(error);
}

const quotaMessage =
  /\b(?:number of allowed queries exceeded|(?:query|rate) limit exceeded|too many (?:requests|queries))\b/i;

/** Classify quota refusals after retry selection so they never take the 429 retry path. */
export async function fetchRdap(url: string, operation: string, ctx: Context) {
  const config = getServerConfig();
  try {
    return await withRetry(
      async ({ signal }) => {
        const response = await fetchWithTimeout(url, config.rdapTimeoutMs, ctx, {
          headers: { Accept: 'application/rdap+json, application/json' },
          signal,
          expectedStatuses: [404],
        }).catch(rethrowWithHttpRecovery);
        const raw: unknown = await response.json();
        return { raw, responseUrl: response.url };
      },
      {
        operation,
        context: ctx,
        maxRetries: config.rdapMaxRetries,
        deadlineMs: 40_000,
        signal: ctx.signal,
        isTransient: transient,
      },
    );
  } catch (error) {
    if (error instanceof SyntaxError)
      throw serviceUnavailable(
        'The registry returned invalid RDAP JSON.',
        { retryable: false },
        { cause: error },
      );
    if (
      error instanceof McpError &&
      error.data?.status === 403 &&
      typeof error.data.body === 'string' &&
      quotaMessage.test(error.data.body)
    ) {
      const { retryAfter } = error.data;
      throw rateLimited(
        'Registry query limit exceeded. Wait before querying this registry again.',
        {
          reason: 'registry_rate_limited',
          status: 403,
          ...(typeof retryAfter === 'number' && { retryAfter }),
        },
      );
    }
    throw error;
  }
}
