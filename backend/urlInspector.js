// urlInspector.js — Active URL unshortener and security analyzer for Fraud Shield.
//
// Solves the limitation where short links (bit.ly, tinyurl, t.co, etc.) hid
// their true destination from both the user and the AI classifier.
//
// Extracts links from text, follows HTTP redirects (up to 5 hops) to find the
// REAL final destination URL, and checks the target domain for typosquatting,
// IP-based hosts, excessive subdomains, and high-risk TLDs.

const axios = require('axios');
const dns = require('dns').promises;
const net = require('net');

// ─── SSRF Protection ─────────────────────────────────────────────────────────
// urlInspector follows HTTP redirects to arbitrary user-supplied URLs. Without
// guardrails an attacker can use it as a proxy to reach internal services:
//   POST /inspect-url { url: "http://169.254.169.254/latest/meta-data/" }
// Resolves each hostname to its IP address and blocks any IP in:
//   - Loopback (127.0.0.0/8, ::1)
//   - Link-local (169.254.0.0/16 — AWS/GCP metadata)
//   - RFC-1918 private (10.x, 172.16-31.x, 192.168.x)
//   - IPv6 private ranges (fc00::/7)

function isPrivateOrReservedIp(ip) {
  if (!net.isIP(ip)) return true; // malformed → block

  // IPv4 checks
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 127) return true;                          // loopback
    if (a === 10) return true;                           // RFC-1918
    if (a === 172 && b >= 16 && b <= 31) return true;   // RFC-1918
    if (a === 192 && b === 168) return true;             // RFC-1918
    if (a === 169 && b === 254) return true;             // link-local / AWS metadata
    if (a === 0) return true;                            // 0.x.x.x
    if (a === 100 && b >= 64 && b <= 127) return true;  // shared address space
    return false;
  }

  // IPv6 checks
  const normalised = ip.toLowerCase();
  if (normalised === '::1') return true;                 // loopback
  if (normalised.startsWith('fc') || normalised.startsWith('fd')) return true; // ULA
  if (normalised.startsWith('fe80')) return true;        // link-local
  return false;
}

// Custom DNS resolver passed to axios so the ACTUAL connection also goes
// through the private-IP filter, not just the isSafeUrl() pre-check above.
// Without this, a DNS-rebinding attacker could pass isSafeUrl() with one
// resolved IP and then have the real HTTP request re-resolve to a private
// IP moments later (TOCTOU) — a classic SSRF bypass technique.
function safeLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    const list = Array.isArray(addresses) ? addresses : [addresses];
    const safe = list.filter((a) => !isPrivateOrReservedIp(a.address));
    if (safe.length === 0) {
      return callback(new Error('SSRF guard: resolved address is private/reserved'));
    }
    if (options && options.all) return callback(null, safe);
    callback(null, safe[0].address, safe[0].family);
  });
}

async function isSafeUrl(urlString) {
  try {
    const parsed = new URL(urlString);
    if (!['http:', 'https:'].includes(parsed.protocol)) return false;

    // Block non-standard or dangerous internal service ports (e.g. SSH, SMTP, Redis, Ollama, Docker API)
    const port = parsed.port ? parseInt(parsed.port, 10) : (parsed.protocol === 'https:' ? 443 : 80);
    const blockedPorts = new Set([21, 22, 23, 25, 53, 110, 143, 6379, 11434, 27017, 9200, 2375, 2376]);
    if (blockedPorts.has(port)) return false;

    // If the host is already a raw IP, check it directly
    if (net.isIP(parsed.hostname)) {
      return !isPrivateOrReservedIp(parsed.hostname);
    }

    // Resolve hostname to IPs and check all of them
    const result = await dns.lookup(parsed.hostname, { all: true }).catch(() => []);
    if (result.length === 0) return false; // unresolvable → block
    return result.every((r) => !isPrivateOrReservedIp(r.address));
  } catch {
    return false;
  }
}

// Regex to detect HTTP/HTTPS URLs in arbitrary text
const URL_REGEX = /(https?:\/\/[^\s<>"'(){}]+)/gi;

// Known link shortener domains
const SHORTENER_DOMAINS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'buff.ly', 'ow.ly',
  'rb.gy', 'cutt.ly', 'shorturl.at', 'rebrand.ly', 't.ly', 'v.gd', 'bl.ink'
]);

// High-risk TLDs disproportionately used in phishing / scam campaigns
const HIGH_RISK_TLDS = new Set([
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'zip', 'mov', 'monster',
  'icu', 'cam', 'cyou', 'buzz', 'fit', 'rest', 'surf', 'click', 'link'
]);

// Well-known Indian brand names frequently targeted by typosquatters
const KNOWN_BRANDS = [
  'sbi', 'hdfc', 'icici', 'axis', 'pnb', 'paytm', 'phonepe', 'gpay',
  'amazon', 'flipkart', 'tataneu', 'airtel', 'jio', 'vi', 'income-tax',
  'aadhaar', 'uidai', 'cbi', 'customs'
];

/**
 * Extracts URLs from raw text.
 */
function extractUrls(text) {
  if (!text || typeof text !== 'string') return [];
  const matches = text.match(URL_REGEX);
  if (!matches) return [];
  // Clean trailing punctuation attached to URLs in prose
  return [...new Set(matches.map(u => u.replace(/[.,;!?\])]+$/, '')))];
}

/**
 * Follows HTTP redirects (up to maxHops) to unshorten a URL and return the final URL.
 */
async function unshortenUrl(originalUrl, maxHops = 5) {
  let currentUrl = originalUrl;
  const redirectChain = [originalUrl];

  for (let hop = 0; hop < maxHops; hop++) {
    try {
      const parsed = new URL(currentUrl);
      const isShortener = SHORTENER_DOMAINS.has(parsed.hostname.toLowerCase());

      // If it's not a known shortener and we already have hops, stop early
      if (!isShortener && hop > 0) break;

      // SSRF check: skip private/internal IPs before making any request
      if (!(await isSafeUrl(currentUrl))) {
        break;
      }

      const res = await axios.head(currentUrl, {
        maxRedirects: 0,
        validateStatus: (status) => status >= 200 && status < 400,
        timeout: 4000,
        lookup: safeLookup,
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) FraudShieldBot/1.0',
        },
      });

      // Check for Location header (301, 302, 307, 308)
      const location = res.headers['location'];
      if (location && res.status >= 300 && res.status < 400) {
        const nextUrl = new URL(location, currentUrl).href;
        if (nextUrl === currentUrl || !(await isSafeUrl(nextUrl))) break; // loop or SSRF prevention
        currentUrl = nextUrl;
        redirectChain.push(currentUrl);
      } else {
        break; // Reached final destination (200 OK)
      }
    } catch (err) {
      // If HEAD fails, try a fast GET with redirect disabled
      if (err.response && err.response.headers && err.response.headers['location']) {
        const nextUrl = new URL(err.response.headers['location'], currentUrl).href;
        if (nextUrl === currentUrl || !(await isSafeUrl(nextUrl))) break;
        currentUrl = nextUrl;
        redirectChain.push(currentUrl);
      } else {
        break; // Network error or no location header — stop tracing
      }
    }
  }

  return {
    originalUrl,
    finalUrl: currentUrl,
    wasUnshortened: currentUrl !== originalUrl,
    redirectChain,
  };
}

/**
 * Analyzes a URL string for security risk flags.
 */
function analyzeUrlSecurity(urlString) {
  const flags = [];
  let riskScoreBonus = 0;

  try {
    const parsed = new URL(urlString);
    const hostname = parsed.hostname.toLowerCase();

    // 1. IP address host check (e.g. http://192.168.1.1/login or http://185.220.101.5/bank)
    const isIpHost = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.startsWith('[');
    if (isIpHost) {
      flags.push(`Uses raw IP address (${hostname}) instead of a domain name`);
      riskScoreBonus += 40;
    }

    // 2. High-risk TLD check
    const parts = hostname.split('.');
    const tld = parts[parts.length - 1];
    if (HIGH_RISK_TLDS.has(tld)) {
      flags.push(`Uses high-risk top-level domain (.${tld}) frequently associated with phishing`);
      riskScoreBonus += 25;
    }

    // 3. Excessive subdomains check (e.g., sbi.com.verify-bank.xyz)
    if (parts.length >= 4 && !isIpHost) {
      flags.push(`Excessive subdomain levels (${parts.length} levels) designed to obscure destination`);
      riskScoreBonus += 20;
    }

    // 4. Typosquatting / Brand impersonation in domain name
    const domainWithoutTld = parts.slice(0, -1).join('.');
    for (const brand of KNOWN_BRANDS) {
      if (domainWithoutTld.includes(brand)) {
        // Check if the base domain actually is the legitimate brand domain
        const isOfficialDomain = (hostname === `${brand}.com` || hostname === `${brand}.in` || hostname === `${brand}.co.in` || hostname.endsWith(`.${brand}.com`) || hostname.endsWith(`.${brand}.in`));
        if (!isOfficialDomain) {
          flags.push(`Brand keyword "${brand}" detected in non-official domain "${hostname}" (possible typosquatting)`);
          riskScoreBonus += 35;
          break;
        }
      }
    }

    // 5. Unencrypted HTTP connection check
    if (parsed.protocol === 'http:') {
      flags.push('Unencrypted HTTP connection (no SSL/TLS encryption)');
      riskScoreBonus += 15;
    }

  } catch (e) {
    flags.push('Malformed URL structure');
    riskScoreBonus += 20;
  }

  return { flags, riskScoreBonus };
}

/**
 * Optional Google Safe Browsing v4 lookup if SAFE_BROWSING_API_KEY is set in .env.
 */
async function checkGoogleSafeBrowsing(targetUrl) {
  const apiKey = process.env.SAFE_BROWSING_API_KEY;
  if (!apiKey) return null;

  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`;
    const payload = {
      client: { clientId: 'fraud-shield-backend', clientVersion: '1.0.0' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url: targetUrl }],
      },
    };

    const res = await axios.post(endpoint, payload, { timeout: 3000 });
    const matches = res.data?.matches;
    if (Array.isArray(matches) && matches.length > 0) {
      const types = matches.map((m) => m.threatType).join(', ');
      return `⚠️ Google Safe Browsing flagged link as dangerous: ${types}`;
    }
  } catch (err) {
    // Non-blocking fallback if Safe Browsing API is unreachable
  }
  return null;
}

/**
 * Inspects all URLs contained in a message text, unshortening them and performing security checks.
 */
async function inspectTextUrls(text) {
  const urls = extractUrls(text);
  if (urls.length === 0) return { hasUrls: false, urlResults: [] };

  const urlResults = await Promise.all(
    urls.slice(0, 3).map(async (url) => { // limit to first 3 URLs to keep latency low
      const unshortened = await unshortenUrl(url);
      const security = analyzeUrlSecurity(unshortened.finalUrl);

      // Check Google Safe Browsing if key is configured
      const safeBrowsingWarning = await checkGoogleSafeBrowsing(unshortened.finalUrl);
      if (safeBrowsingWarning) {
        security.flags.unshift(safeBrowsingWarning);
        security.riskScoreBonus += 50;
      }

      return {
        ...unshortened,
        securityFlags: security.flags,
        riskScoreBonus: security.riskScoreBonus,
      };
    })
  );

  return { hasUrls: true, urlResults };
}

module.exports = {
  extractUrls,
  unshortenUrl,
  analyzeUrlSecurity,
  inspectTextUrls,
};
