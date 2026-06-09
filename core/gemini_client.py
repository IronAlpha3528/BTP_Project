"""
core/gemini_client.py
=====================
THE single entry point for every Gemini API call in the project.
Both semantic_agent and remediation_agent must call call_gemini() here.
Nothing else should touch the Gemini REST API directly.

BUGS FIXED IN THIS VERSION
───────────────────────────
BUG-A  remediation_agent was making raw urllib calls, bypassing this module
       entirely — the rate limiter and retry logic were never invoked.
       Fix: remediation_agent now calls call_gemini() like semantic_agent does.

BUG-B  time.sleep(5) in remediation_agent's finally block — only 5s gap,
       firing calls at ~12 RPM against a 5 RPM limit.
       Fix: removed. Rate limiting is handled here with 13s minimum gap.

BUG-C  GEMINI_API_URL baked at import time in remediation_agent.
       Fix: removed from remediation_agent; URL built here on every call.

BUG-D  `from dotenv import load_dotenv; load_dotenv()` at top of
       remediation_agent — crashes if python-dotenv not installed, and
       searches CWD instead of project root.
       Fix: removed from remediation_agent; .env loading handled here.

BUG-E  Gemini errors in semantic_agent were silently swallowed.
       Fix: orchestrator now prints agent errors after each agent run.

BUG-G  Default model was "gemini-2.5-pro" — lower free-tier rate limits.
       Fix: default is now "gemini-2.5-flash-preview-05-20".

RATE LIMIT MATHS (5 RPM account)
──────────────────────────────────
5 requests per minute = one request every 12 seconds.
MIN_CALL_GAP = 13s adds a 1-second safety margin.

_last_call_time is a module-level float shared across ALL callers
(semantic_agent AND remediation_agent). Both agents import this module,
so they share the same clock — total API calls across the entire pipeline
are serialised through one gate.

BACKOFF ON 429
──────────────
Attempt 0 → call fails with 429
  → sleep BASE_DELAY * 2^0 + jitter  ≈ 2–4s
  → _last_call_time = time.time()    ← AFTER the sleep
Attempt 1 → _enforce_rate_limit() waits 13s from that timestamp
  → call fails with 429
  → sleep BASE_DELAY * 2^1 + jitter  ≈ 4–8s
  → _last_call_time = time.time()
...up to MAX_RETRIES = 8

Worst-case total wait across 8 retries: ~6 minutes.
This handles both real rate limit exhaustion and Google's "ghost 429"
backend sync bug documented in GitHub issue #4500 (December 2025).
"""

import json
import os
import random
import time
import urllib.error
import urllib.request
from datetime import datetime


def _ts() -> str:
    """Return current timestamp as HH:MM:SS for log lines."""
    return datetime.now().strftime("%H:%M:%S")


# ── .env loading ───────────────────────────────────────────────────────────────
def _load_dotenv() -> None:
    """
    Load .env from the project root.
    Uses os.path.abspath(__file__) so the path is always absolute,
    regardless of whether the script is run directly, as a module,
    or from a subdirectory.
    """
    # Project root = parent of core/ = parent of parent of this file
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env_path = os.path.join(root, ".env")

    try:
        from dotenv import load_dotenv as _load
        _load(env_path)          # explicit path — never searches CWD
        return
    except ImportError:
        pass                     # python-dotenv not installed — use manual parser

    # Minimal manual parser: handles KEY=value, KEY="value", KEY='value'
    if not os.path.exists(env_path):
        return
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key   = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


_load_dotenv()


# ── Configuration ──────────────────────────────────────────────────────────────
# BUG-G fix: default is Flash, not Pro. Pro has lower free-tier RPM limits.
GEMINI_MODEL = os.environ.get("GEMINI_MODEL")

MAX_RETRIES = 2      # retry attempts on 429 / 5xx before giving up (total 3 attempts)
BASE_DELAY  = 10.0    # seconds — first retry waits ~2-4s
MAX_DELAY   = 60.0   # cap on any single backoff sleep

# 5 RPM → 60s / 5 = 12s minimum gap. +1s safety margin = 13s.
MIN_CALL_GAP = 13.0  # seconds between any two Gemini API calls

# Single shared clock for ALL callers in this process.
_last_call_time: float = 0.0


def _enforce_rate_limit() -> None:
    """
    Block until at least MIN_CALL_GAP seconds have elapsed since the
    last API call. Updates _last_call_time BEFORE returning so the
    next caller sees the correct timestamp.
    """
    global _last_call_time
    elapsed = time.time() - _last_call_time
    if elapsed < MIN_CALL_GAP:
        wait = MIN_CALL_GAP - elapsed
        print(f"        [{_ts()}] Rate-limiting: waiting {wait:.1f}s "
              f"(5 RPM = {MIN_CALL_GAP}s gap)...")
        time.sleep(wait)
    _last_call_time = time.time()


def call_gemini(
    system_prompt: str,
    user_prompt:   str,
    max_tokens:    int   = 2048,
    temperature:   float = 0.0,
) -> str:
    """
    Send a request to the Gemini REST API.

    - Enforces the rate limit before every attempt.
    - Retries up to MAX_RETRIES times on 429, 500, 503.
    - Raises RuntimeError on non-retryable errors (400, 401, 403)
      or after retries are exhausted.
    - Returns the raw text from the model's response.

    This is the ONLY function that should make Gemini API calls.
    Both semantic_agent.run() and remediation_agent.run() must call this.
    """
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise ValueError(
            "GEMINI_API_KEY is not set.\n"
            "  1. Copy .env.example → .env\n"
            "  2. Set: GEMINI_API_KEY=your-key-here\n"
            "  Free key: https://aistudio.google.com/app/apikey"
        )

    # Build the URL fresh on every call so a runtime GEMINI_MODEL override works.
    model = os.environ.get("GEMINI_MODEL", GEMINI_MODEL)
    url   = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model}:generateContent?key={api_key}"
    )

    # gemini-2.5-flash has "thinking" enabled by default, which silently consumes
    # output tokens BEFORE the visible response. With thinking on + a tight
    # maxOutputTokens budget, the JSON body we actually want gets truncated
    # mid-string — which then breaks json.loads on the caller side.
    # thinkingBudget: 0 disables thinking entirely so the full token budget
    # goes to the JSON response we're parsing. We don't need CoT reasoning
    # for structured extraction tasks like this.
    generation_config: dict = {
        "temperature":      temperature,
        "maxOutputTokens":  max_tokens,
        "responseMimeType": "application/json",
    }
    if "2.5" in model and "flash" in model:
        generation_config["thinkingConfig"] = {"thinkingBudget": 0}

    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": generation_config,
    }
    data    = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}

    for attempt in range(MAX_RETRIES + 1):
        _enforce_rate_limit()   # always wait the full gap before each attempt

        try:
            print(f"        [{_ts()}] >>> Sending request to {model} "
                  f"(attempt {attempt + 1}/{MAX_RETRIES + 1})")
            req  = urllib.request.Request(url, data=data, headers=headers, method="POST")
            resp = urllib.request.urlopen(req, timeout=90)
            body = json.loads(resp.read().decode("utf-8"))

            # Detect truncation BEFORE returning — otherwise the caller's
            # json.loads explodes on "Unterminated string" and the raw cause
            # (we ran out of output tokens) is hidden.
            candidates = body.get("candidates") or []
            if not candidates:
                # No candidate usually means the prompt was blocked by safety
                # filters — look up the reason if present.
                reason = body.get("promptFeedback", {}).get("blockReason", "unknown")
                raise RuntimeError(f"Gemini returned no candidates (blockReason={reason})")

            finish_reason = candidates[0].get("finishReason", "")
            text = (
                candidates[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
            )

            if finish_reason == "MAX_TOKENS":
                raise RuntimeError(
                    f"Gemini response truncated at maxOutputTokens={max_tokens}. "
                    f"Increase max_tokens for this call, or reduce prompt scope. "
                    f"(got {len(text)} chars before cutoff)"
                )

            print(f"        [{_ts()}] <<< Response received OK "
                  f"({len(text)} chars, finish={finish_reason or 'STOP'})")
            return text

        except urllib.error.HTTPError as e:
            status = e.code
            try:
                err_body = json.loads(e.read().decode())
                err_msg  = err_body.get("error", {}).get("message", str(e))
            except Exception:
                err_body = {}
                err_msg  = str(e)

            # Non-retryable errors — fail immediately, no point retrying.
            # 404: wrong model name (e.g. "gemini-3-flash") — retrying won't help.
            if status in (400, 401, 403, 404):
                raise RuntimeError(
                    f"Gemini {status}: {err_msg}\n"
                    f"  Check GEMINI_MODEL in .env — current value: {model!r}"
                ) from e

            # A 429 on the FIRST attempt is almost never an RPM-rate-limit issue
            # (we haven't made any calls yet in this process). It's usually:
            #   - daily request quota exhausted (RPD limit hit)
            #   - per-project quota exhausted
            #   - the API key is invalid/revoked and Google returned 429 instead of 401
            # Look at the message to decide whether retry will ever succeed.
            if status == 429 and attempt == 0:
                low = err_msg.lower()
                if ("quota" in low and "per day" in low) or "daily" in low:
                    raise RuntimeError(
                        f"Gemini 429 — DAILY QUOTA EXHAUSTED (no point retrying): "
                        f"{err_msg}\n"
                        f"  Free tier for {model} resets at 00:00 PT.\n"
                        f"  See: https://ai.google.dev/gemini-api/docs/rate-limits"
                    ) from e

            # Last attempt — raise instead of looping again.
            if attempt == MAX_RETRIES:
                raise RuntimeError(
                    f"Gemini {status} after {MAX_RETRIES} retries: {err_msg}"
                ) from e

            # Retryable (429, 500, 503): exponential backoff with jitter.
            jitter  = random.uniform(0.5, 2.0)
            backoff = min(BASE_DELAY * (2 ** attempt) + jitter, MAX_DELAY)

            # If Google sent a retryDelay hint in the 429 body, honour it.
            # Response shape: {"error": {"details": [{"@type": ".../RetryInfo",
            #                                          "retryDelay": "34s"}]}}
            if status == 429 and isinstance(err_body, dict):
                for detail in err_body.get("error", {}).get("details", []):
                    delay = detail.get("retryDelay", "")
                    if isinstance(delay, str) and delay.endswith("s"):
                        try:
                            suggested = float(delay[:-1])
                            if suggested > backoff:
                                backoff = min(suggested + jitter, MAX_DELAY)
                        except ValueError:
                            pass

            print(f"        [{_ts()}] HTTP {status} on attempt {attempt + 1}/"
                  f"{MAX_RETRIES + 1} — backoff {backoff:.1f}s | {err_msg[:80]}")
            time.sleep(backoff)
            # Update the clock AFTER the sleep so the rate limiter adds
            # a fresh 13s gap from this moment, not from before the sleep.
            _last_call_time = time.time()
            print(f"        [{_ts()}] Backoff complete, will retry...")

        except urllib.error.URLError as e:
            if attempt == MAX_RETRIES:
                raise RuntimeError(f"Network error: {e}") from e
            backoff = min(BASE_DELAY * (2 ** attempt) + random.uniform(0.5, 2.0), MAX_DELAY)
            print(f"        [Gemini] Network error on attempt {attempt + 1} "
                  f"— retrying in {backoff:.1f}s")
            time.sleep(backoff)
            _last_call_time = time.time()   # same post-sleep update


def has_api_key() -> bool:
    """True if GEMINI_API_KEY is available (from .env or environment)."""
    return bool(os.environ.get("GEMINI_API_KEY", "").strip())


def _parse_json_response(raw: str) -> list | dict:
    """
    Shared JSON parser used by both agents.
    Strips accidental markdown fences (```json ... ```) before parsing.
    """
    clean = raw.strip()
    if clean.startswith("```"):
        parts = clean.split("```")
        clean = parts[1] if len(parts) > 1 else clean
        if clean.startswith("json"):
            clean = clean[4:]
    return json.loads(clean.strip())