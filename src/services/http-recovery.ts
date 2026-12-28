/**
 * @fileoverview Recovery for upstream responses that share an error code with timeouts.
 * @module services/http-recovery
 */
import { McpError } from '@cyanheads/mcp-ts-core/errors';

/** Keep the framework's error and private body metadata, overriding only its timeout hint. */
export function rethrowWithHttpRecovery(error: unknown): never {
  if (error instanceof McpError && error.data?.status === 425)
    error.data.recovery = {
      hint: 'The upstream returned HTTP 425 (Too Early). Retry the lookup later.',
    };
  throw error;
}
