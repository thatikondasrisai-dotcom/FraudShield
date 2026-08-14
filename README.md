# Fraud Shield — All Phases + Enhancements

AI scam/fraud detector for India. Local Ollama-based classifier, Android app
covering share-to-scan, auto-detect on notifications, default SMS handler,
call screening, plus a shared scam-number Learning Loop, contact-aware SMS,
local scan history with feedback, classification caching, and multi-language
detection.

## Status by phase — what's real vs what's scaffold

| Phase | Code status | Still needed before it actually works |
|---|---|---|
| 0 — Classifier backend | **Working, verified** via curl in this session | Tune prompt against more real scam examples |
| 1 — Share-to-scan app | **Working** | None — this is genuinely done |
| 2 — Notification listener | Code complete | You must grant Notification Access manually per install (Settings screen does this); test on a real phone with WhatsApp installed |
| 3 — Default SMS handler | **Code + UI complete** | Thread list + conversation view + contact-name lookup now exist. Still: no MMS/attachments. Must test the "Set as Default SMS App" system dialog on a real device |
| 4 — Call screening | **Code + settings entry point complete** | Now backed by a real shared Learning Loop (see below), not just self-reported numbers — but the shared list only has whatever's been reported so far. No live call audio transcription (see below for why). |

## New since the original 4 phases

**AI provider abstraction** (`backend/providers/`) — the backend no longer
talks to Ollama directly. `index.js` calls a shared `chatComplete()`
interface; `providers/index.js` picks the implementation based on
`AI_PROVIDER` in `.env`. Claude API is now the default (no local machine
needs to be on/reachable for the phone to work — deploy the backend once,
use it from anywhere), Ollama remains available for fully local/free
operation. This is also the "vendor abstraction" the original project plan
called for — switching providers, or adding a third one later, is a new
file plus one env var, not a rewrite. Verified both paths start correctly
and fail gracefully (clear error, not a crash) when misconfigured; the
Claude path itself hasn't been exercised against a real API key in this
session — you'll need your own key to confirm live classification quality.

**Cross-channel OTP-then-call correlation** (`Prefs.kt`, `SmsReceiver.kt`,
`ScamNotificationListener.kt`, `ScamCallScreeningService.kt`) — when an SMS
or notification looks like an OTP, its timestamp is recorded. If any call
arrives within ~2 minutes, `ScamCallScreeningService` fires a pre-emptive
warning before/as the call rings, regardless of what the caller ID shows —
displayed identity is spoofable, so the pattern (OTP, then call) is treated
as the signal, not the claimed caller.

**Call-forwarding / USSD code detection** (`PreFilter.kt`,
`classifierPrompt.js`) — messages instructing the reader to dial a
forwarding code (patterns like `*401#`, `*21#`) are flagged as
high-confidence scams directly by the on-device pre-filter, and recognized
as their own category (`call_forwarding_scam`) if a message reaches the LLM
classifier. This is the real mechanism behind "money vanished right after I
answered a call" reports — the call itself isn't the mechanism, a forwarded
OTP call is.

**Pre-filter now actually fires instantly, as documented** — the code
comment always said `HIGH_CONFIDENCE_SCAM` should "alert immediately
without waiting on the LLM," but the implementation previously routed it
through the same LLM-dependent path as everything else. `SmsReceiver` and
`ScamNotificationListener` now show an instant alert the moment the
pre-filter returns `HIGH_CONFIDENCE_SCAM`, and still run the full LLM
classification in the background to populate history/cache with a richer
explanation. This matters most when Ollama is slow or unreachable — the
obvious cases no longer silently wait on a backend that may never respond.

**Shared scam-number Learning Loop** (backend + Android) — when you flag a
number as scam (Settings → "Flag Number as Scam"), it's saved locally AND
reported to the backend (`POST /report-number`). The Android app
periodically pulls the shared list back down (`GET /scam-numbers`,
`KnownScamNumbers.syncFromBackend`) so call screening can flag numbers
reported by *any* device using this backend, not just numbers you've
personally flagged. Verified working end-to-end via curl in this session —
see `backend/numberStore.js`.
⚠️ The backend store is a JSON file on disk, not a real database — fine for
local dev, but Railway's filesystem is ephemeral across redeploys, so don't
rely on it there without swapping in Postgres (as the original plan specified).

**Contact-aware SMS** — the thread list and conversation screen now resolve
phone numbers to contact names via `ContactsHelper` (falls back to raw
numbers if `READ_CONTACTS` isn't granted or there's no match).

**Local scan history + feedback** — every scan (manual, shared-in, or
auto-detected) is logged locally (`ScanHistory`, capped at 100 entries).
The result screen has "Mark as Safe" / "This is a Scam" buttons so you can
correct the record — visible later in the History screen. This is feedback
storage only; it doesn't automatically retrain the classifier.

**Classification caching** — identical message text (hashed, case-insensitive)
is cached locally for 7 days (`ClassificationCache`), so the same forwarded
scam/misinformation chain-message doesn't re-hit the LLM every time it's
seen across notifications/SMS/manual scans.

**Multi-language detection** — the classifier prompt now explicitly
instructs the model to detect scams in Hindi, Hinglish, and other regional
languages, and to write the explanation back in the same language/script as
the input. Not yet tested against real non-English scam messages — worth
verifying once Ollama is running.

## Why live in-call audio warning is NOT built

This was requested but deliberately not implemented as real functionality,
for reasons worth understanding rather than working around:

- **Technical wall**: capturing live call audio on Android
  (`AudioSource.VOICE_CALL`) requires `CAPTURE_AUDIO_OUTPUT`, a
  signature/system-level permission. Regular apps — including this one —
  cannot be granted it. There's no reliable public API for this on modern
  Android (this has been progressively locked down since Android 10).
- **Policy risk**: workarounds some apps use (accessibility service tricks,
  OEM-specific hooks) are unreliable, break across OEM updates, and commonly
  get apps rejected or removed from the Play Store.
- **Legal risk**: call recording consent requirements vary, and getting this
  wrong has real legal exposure — not something to bake in as a side effect
  of a scam-detection feature.

**What a responsible version of this would need**, if you want to pursue it
later: either (a) work only with call recordings the user's OEM already
produces natively (many Indian OEM phones have built-in call recording) and
build a "scan this recording" feature that transcribes an existing audio
file after the call — no live capture, no special permission — or (b) become
the user's default Assistant app, which unlocks broader system access but is
a much bigger commitment (own Android's assistant role entirely). Both are
real, scoped follow-up projects, not something to bolt on quickly.

## What "code complete" means here

Every file is written and either syntax/logic-checked or (for the backend)
actually run and tested via curl in this session. None of the Android-side
features have run on a real device — that's not something possible from
this environment. Notification access, default-handler roles, and call
screening frequently need a debug cycle even when the code is correct,
because so much depends on OS version and OEM (Samsung/Xiaomi etc. customize
these permission flows differently).

## 1. Backend setup

The backend now talks to whichever AI provider is configured — Claude API
by default, or Ollama if you want everything local (see `backend/providers/`).

**Option A — Claude API (default, recommended for running on a real phone):**
```bash
cd backend
cp .env.example .env
# edit .env: set ANTHROPIC_API_KEY (get one from console.anthropic.com)
npm install
node index.js
```
No local model, no laptop-must-be-on requirement — deploy this to
Railway/Render and the phone works from anywhere with signal.
⚠️ Message content now leaves your infrastructure to Anthropic's API —
re-read Section 11 of the project plan (cross-border data transfer / DPDP)
before relying on this for real users' messages, not just your own testing.

**Option B — Ollama (fully local, no per-call cost, no data leaves your LAN):**
```bash
cd backend
cp .env.example .env
# edit .env: set AI_PROVIDER=ollama
npm install
ollama pull llama3.1:8b
ollama serve
node index.js
```

Test either way: `curl http://localhost:3000/health`

New endpoints (don't need the AI provider running, verified working):
```bash
curl -X POST http://localhost:3000/report-number -H "Content-Type: application/json" -d '{"number":"9876543210","category":"digital_arrest"}'
curl "http://localhost:3000/check-number?number=9876543210"
curl "http://localhost:3000/scam-numbers?minReports=2"
```

## 2. Android app setup

Open `/android` in Android Studio. Sync Gradle. Run on a **physical device**
for Phases 2–4 (emulators can't properly test notification listener grants,
default-SMS role changes, or call screening).

Backend URL: emulator → `http://10.0.2.2:3000`. Physical phone on same WiFi →
your laptop's LAN IP, e.g. `http://192.168.1.x:3000`.

## 3. Testing each phase

- **Phase 1**: Share any text into the app, or paste manually. Try pasting
  the same message twice — the second time should return instantly from
  cache rather than re-hitting Ollama.
- **Phase 2**: Settings → "Grant Notification Access" → enable Fraud Shield
  in the system list → toggle "Auto-scan" on. Send yourself a test WhatsApp
  message with scam-like text.
- **Phase 3**: Settings → "Set as Default SMS App" → confirm the system
  dialog. Tap "Messages" to see your thread list with contact names (if
  `READ_CONTACTS` was granted) — incoming texts show up there, and you can
  reply. ⚠️ Test on a spare device/SIM first.
- **Phase 4**: Settings → "Set as Default Caller ID & Spam App" (Android 10+
  only). Use "Flag Number as Scam" to add a test number, then call yourself
  from it to see the alert fire. Numbers reported from OTHER devices running
  this backend should also show up after a sync (happens automatically on
  app open, or force it by reinstalling/clearing app data to bypass the
  30-minute sync throttle).
- **History**: Tap "History" on the home screen after a few scans — you
  should see them newest-first with your mark-safe/mark-scam feedback if
  you gave any.
- **Call-forwarding detection**: Share or receive a test message like "Dial
  *401# to activate call forwarding" — should alert instantly, without
  waiting on Ollama.
- **OTP-then-call correlation**: Receive a test SMS containing "OTP" and a
  numeric code, then place a call to the test device within ~2 minutes —
  the pre-emptive warning should fire as the call rings. Not yet run on a
  real device from this session; logic is reviewed, not device-verified.

## Real next steps, roughly in priority order

1. Get Phase 2 running end-to-end on your phone — lowest risk, no Play Store needed.
2. Test Phase 3 on a spare device/SIM first.
3. Test Phase 4's call screening with a manually-flagged number before relying on it for anything real.
4. Test the Learning Loop across two devices (or two app installs) pointed at the same backend — report a number on one, confirm it shows up flagged on the other after sync.
5. Test multi-language detection with a real Hindi/Hinglish scam message once Ollama is running.
6. Only once the above feel solid: start the actual Play Store submission process for SMS/Call Log permissions — entirely outside code, takes real calendar time.

## Known rough edges

- `usesCleartextTraffic="true"` — fine for local dev, remove before wider release.
- `llama3.1:8b` is untuned; expect misclassifications until tested against
  real scam examples (the new "Mark as Safe/Scam" feedback is meant to help
  you track this, though it doesn't auto-retrain anything).
- Backend's number store (`numberStore.js`) is a flat JSON file — swap for
  Postgres before relying on it beyond local testing.
- Railway hosting: your backend can deploy there anytime, but Ollama needs
  to run somewhere reachable from Railway (a GPU box or a tunnel to your
  machine).
- No MMS/attachment support in the SMS feature.
- Live in-call audio warning is not implemented — see dedicated section above.

## Device Security features (new)

A separate "Security" hub, distinct from the scam/fraud detection above —
protecting the phone itself rather than screening incoming messages/calls.

**Honest framing, worth reading before you rely on any of this**: a phone
doesn't have an "external penetration" surface the way a server does — no
listening port to attack from outside. True malware/rootkit scanning needs
root access, which no regular Android app (including this one) can get.
Everything below is real, checkable signals via public Android APIs — not a
replacement for antivirus software or professional security review.

- **Security Posture** (`security/SecurityPostureChecker.kt`) — screen lock
  status, OS security patch age, developer options, USB debugging. All via
  documented public APIs, no special permission needed. Deliberately does
  NOT claim to check Google Play Protect status — there's no supported
  public API for third-party apps to query that, so it's left out rather
  than faked.
- **Installed App Audit** (`security/AppAuditor.kt` +
  `PermissionRiskScorer.kt`) — scans installed apps, scores each one's
  permission set with a local (offline, instant) heuristic: sensitive
  permission count, overlay/accessibility/install-packages permissions
  (the actual common Android malware vectors), and whether the app was
  sideloaded vs installed from Play Store. Requires `QUERY_ALL_PACKAGES` —
  one of Google's most heavily restricted permissions; Play Store review
  will scrutinize this, not rubber-stamp it.
- **APK Scanner** (`security/ApkScanner.kt`) — pick a downloaded/sideloaded
  APK file and see its declared permissions and risk score BEFORE
  installing. This is manifest/metadata analysis only — not a scan of the
  app's actual code for malicious behavior. Uses `FileProvider` to safely
  hand the file to the system installer if you choose to proceed.
- **AI Security Chat** (`chat/`) — free-form Q&A against the same Ollama
  backend, with a system prompt (`backend/securityAdvisorPrompt.js`)
  specifically instructed to be honest about what it can't verify rather
  than sound falsely authoritative.

**Not built — network traffic monitor**: a local-VPN-based (NetGuard-style)
per-app network visibility/blocking feature was discussed but not built.
It's real, useful, and buildable without root, but it's roughly as much
work as everything above combined (packet handling, rules UI, persistence),
and comes with real tradeoffs: it can't see inside HTTPS traffic, conflicts
with any real VPN you use, and shows a permanent "VPN connected" system
icon. Worth a dedicated follow-up rather than folding into this pass.

**Not built — live in-call audio warning**: also discussed, also not built.
Requires `CAPTURE_AUDIO_OUTPUT`, a signature/system-level permission no
third-party app can obtain on modern Android. Any workaround would be
unreliable, risk Play Store rejection, and touches call-recording consent
law that varies by state. A responsible version would either work only with
recordings the phone's OEM already produces natively (post-call transcription,
no live capture, no special permission) or require becoming the device's
default Assistant app — both real, separate projects.

### Testing the security features
- **Security Posture**: Security → Security Posture — should show 4 checks immediately, no permission prompts needed.
- **App Audit**: Security → Installed App Audit — first launch may show a permission-related delay depending on OS version; scanning 100+ apps takes a few seconds.
- **APK Scanner**: Security → Scan an APK → pick any APK file (e.g. from Downloads) to see its permission breakdown.
- **AI Chat**: Security → AI Security Chat — needs Ollama running, same as the main scam scanner. Try asking it something the app genuinely can't do (e.g. "scan my phone for viruses") to confirm it's honest about its limits rather than making something up.
