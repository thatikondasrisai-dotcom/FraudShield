// claudeProvider.js — hosted Claude API backend.
// This is what makes the phone independent of any specific machine being
// on and reachable — the backend can live on Railway/Render permanently and
// every call goes out to Anthropic's API instead of a local model.
//
// Trade-off worth knowing (see project plan Section 11): using a cloud API
// means message content leaves the device/your infrastructure. Re-open the
// cross-border data transfer / DPDP question before relying on this for
// real users' messages — that consideration was moot with local Ollama and
// isn't anymore with this provider active.
//
// Uses plain axios rather than the Anthropic SDK to avoid adding a
// dependency for a single endpoint call — swap in @anthropic-ai/sdk later
// if you need streaming, retries, or other SDK conveniences.

const axios = require('axios');
const { ProviderError } = require('./ProviderError');

const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;
// Haiku by default: this is a per-message classification call running at
// real volume, so cost and latency matter more here than raw capability —
// upgrade to a stronger model only if Haiku's classifications aren't good
// enough in testing, not by default.
const ANTHROPIC_MODEL = process.env.ANTHROPIC_MODEL || 'claude-haiku-4-5-20251001';
const ANTHROPIC_VERSION = '2023-06-01';
const ANTHROPIC_URL = 'https://api.anthropic.com/v1/messages';

async function chatComplete({ systemPrompt, messages, temperature = 0.2, maxTokens = 1024 }) {
  if (!ANTHROPIC_API_KEY) {
    throw new ProviderError(
      'ANTHROPIC_API_KEY is not set. Add it to backend/.env (get a key from console.anthropic.com).',
      { code: 'CONFIG' }
    );
  }

  try {
    const response = await axios.post(ANTHROPIC_URL, {
      model: ANTHROPIC_MODEL,
      max_tokens: maxTokens,
      temperature,
      system: systemPrompt,
      messages: messages.map((m) => ({ role: m.role, content: m.content })),
    }, {
      headers: {
        'x-api-key': ANTHROPIC_API_KEY,
        'anthropic-version': ANTHROPIC_VERSION,
        'content-type': 'application/json',
      },
      timeout: 30000,
    });

    const textBlock = response.data?.content?.find((block) => block.type === 'text');
    if (!textBlock?.text) {
      throw new ProviderError('No text content returned from Claude API', { code: 'UPSTREAM_ERROR' });
    }
    return textBlock.text;
  } catch (err) {
    if (err instanceof ProviderError) throw err;
    if (err.response) {
      const detail = err.response.data?.error?.message || JSON.stringify(err.response.data);
      throw new ProviderError(`Claude API error (${err.response.status}): ${detail}`, { code: 'UPSTREAM_ERROR' });
    }
    throw new ProviderError(`Could not reach Claude API: ${err.message}`, { code: 'UNREACHABLE' });
  }
}

async function healthCheck() {
  // Deliberately not sending a real request here — every call to the Claude
  // API costs money, and a health check shouldn't. Reachability is only
  // truly confirmed by a real /classify call; this just reports whether the
  // provider is configured at all.
  return {
    provider: 'claude',
    reachable: Boolean(ANTHROPIC_API_KEY),
    model: ANTHROPIC_MODEL,
    note: ANTHROPIC_API_KEY ? undefined : 'ANTHROPIC_API_KEY is not set',
  };
}

module.exports = { chatComplete, healthCheck };
