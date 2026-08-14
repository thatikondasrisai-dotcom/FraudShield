// index.js — Fraud Shield backend
// Exposes POST /classify which takes { text, inputType } and returns
// a structured scam-risk verdict. Talks to whichever AI provider is
// configured via providers/index.js (Claude API by default, Ollama as an
// option) — this file never talks to a provider directly, only through
// that abstraction.

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const { SYSTEM_PROMPT, buildUserMessage } = require('./classifierPrompt');
const { SECURITY_ADVISOR_PROMPT } = require('./securityAdvisorPrompt');
const numberStore = require('./numberStore');
const urlInspector = require('./urlInspector');
const provider = require('./providers');
const { ProviderError } = require('./providers/ProviderError');

const app = express();

// ─── CORS ─────────────────────────────────────────────────────────────────
// The Android app is NOT a browser client, so CORS doesn't protect it.
// We restrict CORS to prevent a malicious web page from calling our API
// using a victim's browser session. Leave CORS_ORIGIN blank if no web
// dashboard is deployed.
const allowedOrigins = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: allowedOrigins.length > 0
      ? (origin, cb) => {
          // Allow requests with no origin (e.g. mobile apps, curl)
          if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
          cb(new Error(`CORS: origin ${origin} not allowed`));
        }
      : false, // No browser origins allowed unless configured
  })
);

app.use(express.json({ limit: '1mb' }));

// ─── Auth middleware ───────────────────────────────────────────────────────
// All endpoints (except /health) require the X-Api-Key header to match
// API_SECRET_KEY in .env. This prevents strangers from using your AI
// provider quota and poisoning the scam-number Learning Loop.
const API_SECRET_KEY = process.env.API_SECRET_KEY;
if (!API_SECRET_KEY || API_SECRET_KEY === 'change-me-before-deploying') {
  console.warn(
    '[WARN] API_SECRET_KEY is not set or is using the default value. ' +
    'All authenticated endpoints are unprotected. Set a real secret in .env before deploying.'
  );
}

function requireApiKey(req, res, next) {
  // Skip auth when no key is configured (development convenience) OR when
  // the key matches. Always require auth when a real key is configured.
  if (!API_SECRET_KEY || API_SECRET_KEY === 'change-me-before-deploying') {
    return next();
  }
  const provided = req.headers['x-api-key'];
  if (!provided) {
    return res.status(401).json({ error: 'Missing or invalid X-Api-Key header.' });
  }
  // Hash both values to SHA-256 digests before comparison.
  // This guarantees fixed 32-byte buffer lengths for crypto.timingSafeEqual,
  // preventing timing-oracle attacks that infer key length via early returns.
  const hash = (data) => crypto.createHash('sha256').update(String(data)).digest();
  const a = hash(provided);
  const b = hash(API_SECRET_KEY);
  const match = crypto.timingSafeEqual(a, b);
  if (!match) {
    return res.status(401).json({ error: 'Missing or invalid X-Api-Key header.' });
  }
  next();
}

// ─── Rate limiting ─────────────────────────────────────────────────────────
// Global limiter: broad protection against runaway clients.
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests — please slow down.' },
});

// Classifier/chat limiter: tighter limit on the expensive LLM endpoints.
// Each hit costs money on Claude; 30 per 15-min window (~2/min) is plenty
// for a legitimate single user and blocks accidental/malicious runaway callers.
const llmLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'LLM rate limit reached — wait a few minutes before retrying.' },
});

// URL inspector limiter: each call can make up to 3 outbound HTTP requests.
// Use a separate, tighter limiter so it can't be used as an HTTP amplification
// proxy up to the global 200-req ceiling.
const urlLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'URL inspection rate limit reached — wait a few minutes.' },
});

app.use(globalLimiter);

// ─── Helpers ───────────────────────────────────────────────────────────────

function quickReject(text) {
  if (!text || typeof text !== 'string' || text.trim().length === 0) {
    return {
      risk_score: 0,
      risk_level: 'safe',
      category: 'other_suspicious',
      red_flags: [],
      explanation: "There wasn't any content to analyze.",
      recommended_action: 'Share the actual message text or screenshot to get a real result.',
    };
  }
  return null;
}

function safeParseJson(raw) {
  // Strip accidental markdown fences and grab the first {...} block just in case
  // the model adds any stray text around the JSON.
  let cleaned = raw.replace(/^```json\s*/i, '').replace(/^```\s*/i, '').replace(/```\s*$/i, '').trim();
  const match = cleaned.match(/\{[\s\S]*\}/);
  if (match) cleaned = match[0];
  return JSON.parse(cleaned);
}

// Maps a ProviderError's code to an HTTP status + body, so /classify and
// /chat don't each need their own copy of this logic.
function respondToProviderError(res, err) {
  if (err instanceof ProviderError) {
    const status = { CONFIG: 500, UNREACHABLE: 503, UPSTREAM_ERROR: 502 }[err.code] || 500;
    console.error(`Provider error (${err.code}):`, err.message);
    return res.status(status).json({ error: err.message });
  }
  console.error('Unexpected error:', err);
  return res.status(500).json({ error: 'An unexpected error occurred. Check the server logs.' });
}

// ─── Routes ────────────────────────────────────────────────────────────────

// /health is intentionally public — no auth, no rate limit beyond the global
// one. Uptime monitors, Railway health checks, and manual curl checks all hit
// this without needing a key.
app.get('/health', async (req, res) => {
  const providerHealth = await provider.healthCheck();
  res.json({ status: 'ok', ...providerHealth });
});

// Dynamic AI Model / Provider Switcher
app.get('/provider', requireApiKey, async (req, res) => {
  const health = await provider.healthCheck();
  res.json(health);
});

app.post('/provider', requireApiKey, async (req, res) => {
  const { provider: newProvider } = req.body || {};
  if (!newProvider) {
    return res.status(400).json({ error: 'provider field is required (e.g. "ollama", "gemini", "claude")' });
  }
  try {
    const updated = provider.setPrimaryProvider(newProvider);
    const health = await provider.healthCheck();
    res.json({ message: `Switched AI model provider to ${updated}`, activeProvider: updated, health });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/classify', requireApiKey, llmLimiter, async (req, res) => {
  const { text, inputType } = req.body || {};

  const rejected = quickReject(text);
  if (rejected) return res.json(rejected);

  try {
    // Perform active URL unshortening & link security analysis
    const urlAnalysis = await urlInspector.inspectTextUrls(text);

    const providerOverride = req.headers['x-ai-provider'] || req.body?.provider;
    const raw = await provider.chatComplete({
      systemPrompt: SYSTEM_PROMPT,
      messages: [{ role: 'user', content: buildUserMessage(text, inputType || 'message', urlAnalysis) }],
      temperature: 0.2,
      jsonMode: true, // only used by the Ollama provider
      providerOverride,
    });

    let result;
    try {
      result = safeParseJson(raw);
    } catch (parseErr) {
      console.error('Failed to parse classifier JSON:', raw);
      return res.status(502).json({ error: 'Classifier returned malformed output', raw });
    }

    // Merge automated link inspection findings into the result if URLs were analyzed
    if (urlAnalysis.hasUrls) {
      result.url_analysis = urlAnalysis.urlResults;
      // If link inspector found severe link flags, ensure red_flags include them
      urlAnalysis.urlResults.forEach((u) => {
        if (u.securityFlags.length > 0 && Array.isArray(result.red_flags)) {
          u.securityFlags.forEach((flag) => {
            if (!result.red_flags.includes(flag)) {
              result.red_flags.push(flag);
            }
          });
        }
      });
    }

    return res.json(result);
  } catch (err) {
    return respondToProviderError(res, err);
  }
});

// Standalone URL unshortener and safety inspector endpoint
app.post('/inspect-url', requireApiKey, urlLimiter, async (req, res) => {
  const { url, text } = req.body || {};
  const targetText = url || text;
  if (!targetText || typeof targetText !== 'string') {
    return res.status(400).json({ error: 'url or text string is required' });
  }

  const analysis = await urlInspector.inspectTextUrls(targetText);
  res.json(analysis);
});

// ===== Learning Loop: shared scam-number reporting =====
// Any device running Fraud Shield can report a number here, and any device
// can check whether OTHERS have already reported it — this is what makes
// call screening proactive instead of only protecting the person who
// manually flagged a number after the fact.

// Known scam categories — used to validate /report-number input.
const VALID_CATEGORIES = new Set([
  'digital_arrest', 'phishing_otp', 'fake_job', 'investment_scam', 'loan_scam',
  'call_forwarding_scam', 'lottery_prize', 'romance_impersonation',
  'misinformation', 'malicious_link', 'other_suspicious',
]);

app.post('/report-number', requireApiKey, async (req, res) => {
  const { number, category } = req.body || {};
  if (!number || typeof number !== 'string') {
    return res.status(400).json({ error: 'number is required' });
  }
  // Validate category against a strict allow-list to prevent arbitrary keys
  // being injected into the JSONB categories column (storage DoS + data pollution).
  const safeCategory = (category && VALID_CATEGORIES.has(category)) ? category : null;
  const result = await numberStore.reportNumber(number, safeCategory);
  if (!result) {
    return res.status(400).json({ error: 'Invalid number format' });
  }
  res.json({ status: 'reported', ...result });
});

app.get('/check-number', requireApiKey, async (req, res) => {
  const { number } = req.query;
  if (!number) return res.status(400).json({ error: 'number query param is required' });
  const result = await numberStore.checkNumber(number);
  res.json(result || { reportCount: 0 });
});

// Used by the Android app to periodically sync a local cache for the
// CallScreeningService fast-path lookup (which must stay synchronous/local —
// see KnownScamNumbers.kt comments on the Android side for why).
app.get('/scam-numbers', requireApiKey, async (req, res) => {
  const minReports = parseInt(req.query.minReports, 10) || 1;
  // Paginate: return at most 500 entries per call to avoid megabyte-sized
  // responses on low-RAM devices and Railway memory spikes during bulk syncs.
  const page = Math.max(0, parseInt(req.query.page, 10) || 0);
  const PAGE_SIZE = 500;
  const allNumbers = await numberStore.listAll(minReports);
  const slice = allNumbers.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  res.json({
    numbers: slice,
    page,
    pageSize: PAGE_SIZE,
    total: allNumbers.length,
    hasMore: (page + 1) * PAGE_SIZE < allNumbers.length,
  });
});

// ===== AI security chat =====
// Free-form conversational advice, separate from /classify's structured
// single-shot verdicts. Takes the ongoing conversation so far and returns
// the next assistant reply.

const MAX_CHAT_HISTORY = 20; // messages, not turns — caps prompt size/cost
const MAX_CHAT_MESSAGE_LENGTH = 10_000; // chars — prevents prompt-injection via enormous inputs

app.post('/chat', requireApiKey, llmLimiter, async (req, res) => {
  const { messages, deviceContext } = req.body || {};

  if (!Array.isArray(messages) || messages.length === 0) {
    return res.status(400).json({ error: 'messages array is required' });
  }

  const validRoles = new Set(['user', 'assistant']);
  const isValid = messages.every(
    (m) =>
      m &&
      validRoles.has(m.role) &&
      typeof m.content === 'string' &&
      m.content.trim().length > 0 &&
      m.content.length <= MAX_CHAT_MESSAGE_LENGTH
  );
  if (!isValid) {
    return res.status(400).json({
      error: `Each message needs a valid role (user/assistant), non-empty content, and content must be ≤ ${MAX_CHAT_MESSAGE_LENGTH} characters.`,
    });
  }

  // Keep only the most recent turns if the conversation has grown long
  const trimmedHistory = messages.slice(-MAX_CHAT_HISTORY);
  let dynamicSystemPrompt = SECURITY_ADVISOR_PROMPT;

  // Enrich system context with actual device security posture if provided.
  // SECURITY: Sanitise every field before injecting into the system prompt to prevent
  // prompt-injection attacks from a compromised or malicious client.
  if (deviceContext && Array.isArray(deviceContext.postureChecks)) {
    const ALLOWED_POSTURE_STATUSES = new Set(['GOOD', 'WARNING', 'INFO', 'ERROR']);
    const sanitisePostureField = (s) =>
      typeof s === 'string'
        ? s.replace(/[^\w\s.,:()'\-]/g, '').slice(0, 200)
        : '';
    const listenerActive = deviceContext.listenerEnabled === true ? 'Yes' : 'No';
    const safeChecks = deviceContext.postureChecks
      .filter((c) => c && ALLOWED_POSTURE_STATUSES.has(String(c.status).toUpperCase()))
      .map((c) => `- ${sanitisePostureField(c.title)} [${String(c.status).toUpperCase()}]: ${sanitisePostureField(c.detail)}`);
    if (safeChecks.length > 0) {
      dynamicSystemPrompt +=
        `\n\n## User Device Real-Time Security Posture Context\n` +
        `Real-time Protection Active: ${listenerActive}\n` +
        safeChecks.join('\n');
    }
  }

  // Live in-line URL inspection: if user message contains links, unshorten and inspect them on the fly
  const latestMessage = trimmedHistory[trimmedHistory.length - 1];
  if (latestMessage && latestMessage.role === 'user') {
    try {
      const urlAnalysis = await urlInspector.inspectTextUrls(latestMessage.content);
      if (urlAnalysis.hasUrls) {
        dynamicSystemPrompt += `\n\n## Live Link Inspection Findings for User Message\n` +
          JSON.stringify(urlAnalysis.urlResults, null, 2);
      }
    } catch (urlErr) {
      // Non-blocking fallback if URL inspection fails
    }
  }

  try {
    const providerOverride = req.headers['x-ai-provider'] || req.body?.provider;
    const reply = await provider.chatComplete({
      systemPrompt: dynamicSystemPrompt,
      messages: trimmedHistory,
      temperature: 0.4,
      maxTokens: 2048, // advisor responses are structured and long — 1024 was too short
      providerOverride,
    });

    return res.json({ reply });
  } catch (err) {
    return respondToProviderError(res, err);
  }
});

// ─── Startup ───────────────────────────────────────────────────────────────

const PORT = process.env.PORT || 3000;

(async () => {
  // numberStore.init() is a no-op with the JSON fallback, but creates the
  // Postgres table when DATABASE_URL is configured — do this before accepting
  // requests to avoid a race on the first /report-number call.
  await numberStore.init();

  app.listen(PORT, () => {
    console.log(`Fraud Shield backend listening on port ${PORT}`);
    console.log(`Using AI provider: ${provider.activeProviderName}`);
    console.log(`Number store: ${numberStore.activeStoreName}`);
    console.log(`Auth: ${API_SECRET_KEY && API_SECRET_KEY !== 'change-me-before-deploying' ? 'enabled (X-Api-Key required)' : 'DISABLED — set API_SECRET_KEY before deploying'}`);
  });
})();
