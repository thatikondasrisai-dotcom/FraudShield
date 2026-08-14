// ProviderError.js
// Common error shape both providers throw, so index.js can map to the right
// HTTP status without needing to know which provider is active.
//
// code values:
//   'CONFIG'      — missing required setup (e.g. no API key). Fix before retrying.
//   'UNREACHABLE' — couldn't reach the provider at all (network/connection).
//   'UPSTREAM_ERROR' — provider reached, but it returned an error or empty content.

class ProviderError extends Error {
  constructor(message, { code = 'UPSTREAM_ERROR' } = {}) {
    super(message);
    this.name = 'ProviderError';
    this.code = code;
  }
}

module.exports = { ProviderError };
