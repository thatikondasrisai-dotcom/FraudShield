// ollamaProvider.js — local Ollama backend.
// No cost per call, no data ever leaves your machine/LAN, but requires
// Ollama running somewhere reachable from wherever this backend runs —
// which in practice means your laptop has to be on. Good for development
// and for keeping message content fully local; not good for "always on"
// use from a phone away from home WiFi.

const axios = require('axios');
const { ProviderError } = require('./ProviderError');

const OLLAMA_HOST = process.env.OLLAMA_HOST || 'http://localhost:11434';
const OLLAMA_MODEL = process.env.OLLAMA_MODEL || 'llama3.1:8b';

async function chatComplete({ systemPrompt, messages, temperature = 0.2, jsonMode = false, maxTokens }) {
  try {
    const response = await axios.post(`${OLLAMA_HOST}/api/chat`, {
      model: OLLAMA_MODEL,
      messages: [{ role: 'system', content: systemPrompt }, ...messages],
      stream: false,
      ...(jsonMode ? { format: 'json' } : {}),
      // num_predict is Ollama's equivalent of max_tokens — without it, the
      // maxTokens the caller asked for (e.g. 2048 for /chat advisor replies)
      // was silently ignored and the model's own default length applied instead.
      options: { temperature, ...(maxTokens ? { num_predict: maxTokens } : {}) },
    }, { timeout: 60000 });

    const raw = response.data?.message?.content;
    if (!raw) {
      throw new ProviderError('No content returned from Ollama', { code: 'UPSTREAM_ERROR' });
    }
    return raw;
  } catch (err) {
    if (err instanceof ProviderError) throw err;
    if (err.code === 'ECONNREFUSED') {
      throw new ProviderError(`Could not reach Ollama at ${OLLAMA_HOST}. Is it running?`, { code: 'UNREACHABLE' });
    }
    throw new ProviderError(`Ollama request failed: ${err.message}`, { code: 'UPSTREAM_ERROR' });
  }
}

async function healthCheck() {
  try {
    await axios.get(`${OLLAMA_HOST}/api/tags`, { timeout: 5000 });
    return { provider: 'ollama', reachable: true, model: OLLAMA_MODEL };
  } catch {
    return { provider: 'ollama', reachable: false, model: OLLAMA_MODEL };
  }
}

module.exports = { chatComplete, healthCheck };
