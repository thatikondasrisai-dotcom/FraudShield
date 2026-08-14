// providers/index.js — vendor abstraction with automatic fallback + circuit breaker.
//
// Everything else in this backend calls chatComplete()/healthCheck() from
// here and never talks to Ollama, Anthropic, or Gemini directly.
//
// Provider options (AI_PROVIDER env var):
//   "gemini"  — Google Gemini free tier. Requires GEMINI_API_KEY.
//   "claude"  — Anthropic Claude hosted API. Requires ANTHROPIC_API_KEY.
//   "ollama"  — Fully local, no per-call cost. Requires Ollama running.
//
// ─── Automatic fallback (FALLBACK_PROVIDER env var) ───────────────────────
//
// If the primary provider fails for ANY reason (bad key, quota, unreachable),
// the request is automatically retried on the fallback provider. Set to "none"
// to disable.
//
// ─── Circuit breaker ────────────────────────────────────────────────────────
//
// Without a circuit breaker, every request incurs the full primary-provider
// timeout (30 s) before falling back — making the app appear frozen when the
// primary is down. The circuit breaker solves this:
//
//   CLOSED (normal) ──[N consecutive failures]──► OPEN (skip primary)
//   OPEN ──[CIRCUIT_RESET_MS elapses]──► HALF-OPEN (one probe attempt)
//   HALF-OPEN ──[probe succeeds]──► CLOSED
//   HALF-OPEN ──[probe fails]──► OPEN again (reset timer)
//
// While OPEN the fallback is used directly with no primary timeout penalty.

const { ProviderError } = require('./ProviderError');

const PROVIDER  = (process.env.AI_PROVIDER      || 'gemini').toLowerCase();
const FALLBACK  = (process.env.FALLBACK_PROVIDER || 'ollama').toLowerCase();

// How many consecutive primary failures before the circuit opens.
const CIRCUIT_FAILURE_THRESHOLD = parseInt(process.env.CIRCUIT_FAILURE_THRESHOLD, 10) || 3;
// How long (ms) to keep the circuit open before trying a probe again.
const CIRCUIT_RESET_MS = parseInt(process.env.CIRCUIT_RESET_MS, 10) || 60_000; // 1 minute

const providers = {
  claude: require('./claudeProvider'),
  ollama: require('./ollamaProvider'),
  gemini: require('./geminiProvider'),
};

if (!providers[PROVIDER]) {
  throw new Error(
    `Unknown AI_PROVIDER "${PROVIDER}" — expected "claude", "gemini", or "ollama".`
  );
}

let currentProviderName = PROVIDER;

function getPrimaryProvider() {
  return providers[currentProviderName] || providers['gemini'];
}

function setPrimaryProvider(name) {
  const lower = String(name || '').toLowerCase();
  if (!providers[lower]) {
    throw new Error(`Unknown AI provider "${name}" — expected "claude", "gemini", or "ollama".`);
  }
  currentProviderName = lower;
  console.log(`[Provider] Switched active provider to: ${currentProviderName}`);
  return currentProviderName;
}

// Resolve fallback: disabled if FALLBACK_PROVIDER=none, same as primary, or unknown.
const fallbackProvider =
  FALLBACK !== 'none' && FALLBACK !== PROVIDER && providers[FALLBACK]
    ? providers[FALLBACK]
    : null;

// ─── Circuit breaker state ────────────────────────────────────────────────
let circuitState     = 'CLOSED'; // 'CLOSED' | 'OPEN' | 'HALF-OPEN'
let consecutiveFails = 0;
let openedAt         = null;     // timestamp when circuit last opened

function recordSuccess() {
  consecutiveFails = 0;
  if (circuitState !== 'CLOSED') {
    console.info(`[Circuit] Primary provider ${currentProviderName} recovered — circuit CLOSED.`);
    circuitState = 'CLOSED';
    openedAt     = null;
  }
}

function recordFailure() {
  consecutiveFails++;
  if (circuitState === 'CLOSED' && consecutiveFails >= CIRCUIT_FAILURE_THRESHOLD) {
    circuitState = 'OPEN';
    openedAt     = Date.now();
    console.warn(
      `[Circuit] ${consecutiveFails} consecutive failures from ${currentProviderName}. ` +
      `Circuit OPEN — using ${FALLBACK} directly for ${CIRCUIT_RESET_MS / 1000}s.`
    );
  }
}

/** True when the circuit should allow a single probe attempt. */
function shouldProbe() {
  if (circuitState === 'OPEN' && Date.now() - openedAt >= CIRCUIT_RESET_MS) {
    circuitState = 'HALF-OPEN';
    console.info(`[Circuit] Probing primary provider ${currentProviderName}…`);
    return true;
  }
  return false;
}

/** True if the primary should be attempted (CLOSED, or a scheduled probe). */
function shouldUsePrimary() {
  if (circuitState === 'CLOSED') return true;
  if (circuitState === 'HALF-OPEN') return true; // probe already started
  if (shouldProbe()) return true; // OPEN → just transitioned to HALF-OPEN
  return false;
}

// ─── chatComplete with fallback + circuit breaker ─────────────────────────

async function chatComplete(opts) {
  // Direct per-request override (e.g. via X-AI-Provider header)
  if (opts && opts.providerOverride) {
    const overrideKey = String(opts.providerOverride).toLowerCase();
    if (providers[overrideKey]) {
      return await providers[overrideKey].chatComplete(opts);
    }
  }

  const activePrimary = getPrimaryProvider();
  const usePrimary = shouldUsePrimary();

  if (usePrimary) {
    try {
      const result = await activePrimary.chatComplete(opts);
      recordSuccess();
      return result;
    } catch (primaryErr) {
      if (primaryErr instanceof ProviderError) {
        recordFailure();
        if (fallbackProvider) {
          console.warn(
            `[Fallback] ${currentProviderName} failed (${primaryErr.code}: ${primaryErr.message}). ` +
            `Retrying with ${FALLBACK}…`
          );
          return await tryFallback(opts, primaryErr);
        }
      }
      // No fallback, or non-ProviderError — rethrow.
      throw primaryErr;
    }
  }

  // Circuit is OPEN and not time to probe yet: use fallback directly.
  if (fallbackProvider) {
    console.info(`[Circuit] Circuit OPEN — routing directly to ${FALLBACK}.`);
    return await tryFallback(opts, null);
  }

  // Circuit is OPEN but no fallback configured — must still try primary.
  console.warn(`[Circuit] Circuit OPEN but no fallback — attempting primary anyway.`);
  try {
    const result = await activePrimary.chatComplete(opts);
    recordSuccess();
    return result;
  } catch (err) {
    recordFailure();
    throw err;
  }
}

/** Try the fallback provider, throwing if it also fails. */
async function tryFallback(opts, primaryErr) {
  try {
    const result = await fallbackProvider.chatComplete(opts);
    console.info(`[Fallback] ${FALLBACK} succeeded.`);
    return result;
  } catch (fallbackErr) {
    console.error(
      `[Fallback] ${FALLBACK} also failed ` +
      `(${fallbackErr.code}: ${fallbackErr.message}).` +
      (primaryErr ? ` Original ${currentProviderName} error: ${primaryErr.message}` : '')
    );
    throw fallbackErr;
  }
}

// ─── healthCheck — runs both providers IN PARALLEL ────────────────────────

async function healthCheck() {
  const activePrimary = getPrimaryProvider();
  const checks = await Promise.allSettled([
    activePrimary.healthCheck(),
    fallbackProvider ? fallbackProvider.healthCheck() : Promise.resolve(null),
  ]);

  const primary  = checks[0].status === 'fulfilled' ? checks[0].value : { provider: currentProviderName, reachable: false };
  const fallback = fallbackProvider
    ? (checks[1].status === 'fulfilled' ? checks[1].value : { provider: FALLBACK, reachable: false })
    : null;

  return {
    ...primary,
    activeProvider: currentProviderName,
    circuit: circuitState,
    availableProviders: Object.keys(providers),
    ...(fallback ? { fallback: { provider: FALLBACK, ...fallback } } : {}),
  };
}

if (fallbackProvider) {
  console.log(
    `[Provider] Primary: ${currentProviderName} | Fallback: ${FALLBACK} ` +
    `(circuit opens after ${CIRCUIT_FAILURE_THRESHOLD} failures, resets after ${CIRCUIT_RESET_MS / 1000}s)`
  );
} else {
  console.log(`[Provider] Primary: ${currentProviderName} | No fallback configured`);
}

module.exports = {
  chatComplete,
  healthCheck,
  setPrimaryProvider,
  get activeProviderName() {
    return fallbackProvider
      ? `${currentProviderName} (fallback: ${FALLBACK})`
      : currentProviderName;
  },
};
