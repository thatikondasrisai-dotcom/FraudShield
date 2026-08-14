// geminiProvider.js — Google Gemini API backend (free tier available).
//
// Free tier (Google AI Studio key): 1,500 requests/day, 15 requests/minute
// on gemini-1.5-flash. No credit card required. Get a key at:
//   https://aistudio.google.com/app/apikey
//
// The Gemini API accepts a "system_instruction" field for system prompts
// and a "contents" array for the conversation, which differs slightly from
// the OpenAI-style role/content format used by Claude and Ollama. This
// provider handles that translation so the rest of the backend is unchanged.
//
// Trade-off: like Claude, using Gemini means message content leaves your
// device/infrastructure to Google's API. Re-read the project plan's
// data-handling notes (Section 11) before using this for real users' messages.

const axios = require('axios');
const { ProviderError } = require('./ProviderError');

const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
// gemini-1.5-flash: free tier, fast, great for classification tasks.
const GEMINI_MODEL = process.env.GEMINI_MODEL || 'gemini-1.5-flash';
// Key passed as a header (not in the URL) so it doesn't appear in proxy /
// access logs that record the full request URL.
const GEMINI_BASE_URL = 'https://generativelanguage.googleapis.com/v1beta/models';

async function chatComplete({ systemPrompt, messages, temperature = 0.2, maxTokens }) {
  if (!GEMINI_API_KEY) {
    throw new ProviderError(
      'GEMINI_API_KEY is not set. Add it to backend/.env — get a free key at https://aistudio.google.com/app/apikey',
      { code: 'CONFIG' }
    );
  }

  // Convert the shared message format to Gemini's "contents" structure.
  // Gemini uses "model" instead of "assistant" for the role name.
  const contents = messages.map((m) => ({
    role: m.role === 'assistant' ? 'model' : 'user',
    parts: [{ text: m.content }],
  }));

  const url = `${GEMINI_BASE_URL}/${GEMINI_MODEL}:generateContent`;

  try {
    const response = await axios.post(url, {
      system_instruction: systemPrompt ? { parts: [{ text: systemPrompt }] } : undefined,
      contents,
      generationConfig: {
        temperature,
        maxOutputTokens: maxTokens || 1024,
      },
    }, {
      headers: {
        'content-type': 'application/json',
        // Passing the key as a header keeps it out of proxy / access logs
        // that record the full request URL.
        'x-goog-api-key': GEMINI_API_KEY,
      },
      timeout: 30000,
    });

    const text = response.data?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!text) {
      throw new ProviderError('No text content returned from Gemini API', { code: 'UPSTREAM_ERROR' });
    }
    return text;
  } catch (err) {
    if (err instanceof ProviderError) throw err;
    if (err.response) {
      const detail = err.response.data?.error?.message || JSON.stringify(err.response.data);
      const status = err.response.status;
      // 429 = quota exceeded on the free tier
      if (status === 429) {
        throw new ProviderError(
          `Gemini free-tier rate limit reached. Wait a minute or switch to a paid key.`,
          { code: 'UPSTREAM_ERROR' }
        );
      }
      throw new ProviderError(`Gemini API error (${status}): ${detail}`, { code: 'UPSTREAM_ERROR' });
    }
    throw new ProviderError(`Could not reach Gemini API: ${err.message}`, { code: 'UNREACHABLE' });
  }
}

async function healthCheck() {
  // Same approach as the Claude provider — don't spend a real request on a
  // health check. Just confirm the key is configured.
  return {
    provider: 'gemini',
    reachable: Boolean(GEMINI_API_KEY),
    model: GEMINI_MODEL,
    note: GEMINI_API_KEY
      ? undefined
      : 'GEMINI_API_KEY is not set — get a free key at https://aistudio.google.com/app/apikey',
  };
}

module.exports = { chatComplete, healthCheck };
