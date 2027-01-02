"""
apiclient.py
============
Retry wrapper around the Messages API call.

A recon session is a long chain of dependent turns: turn eleven cannot be
retried in isolation, because it depends on the ten before it. A single
transient 429 or 500 therefore does not cost one call, it costs the session
and everything already spent on it. That asymmetry is why retry belongs here
rather than being left to the operator to notice and restart.

Only errors that are actually transient are retried. An authentication
failure or a malformed request will fail identically on the fifth attempt as
on the first, so retrying them wastes the operator's time and hides the real
problem behind a delay.
"""

import getpass
import os
import random
import sys
import time

import console

DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_BASE_DELAY = 1.0     # seconds
DEFAULT_MAX_DELAY = 30.0


def _is_retryable(exc: Exception) -> bool:
    """
    Decide whether an exception is worth another attempt.

    Matched by class name rather than by importing the SDK's exception types,
    so this module stays importable (and testable) without the SDK present
    and does not break if the SDK reorganises its exception hierarchy.
    """
    name = type(exc).__name__
    if name in {
        "RateLimitError",
        "APIConnectionError",
        "APITimeoutError",
        "InternalServerError",
        "APIStatusError",
        "OverloadedError",
    }:
        # APIStatusError is the generic parent; only retry it for 5xx/429.
        status = getattr(exc, "status_code", None)
        if name == "APIStatusError" and status is not None:
            return status == 429 or 500 <= int(status) < 600
        return True
    status = getattr(exc, "status_code", None)
    if status is not None:
        try:
            return int(status) == 429 or 500 <= int(status) < 600
        except (TypeError, ValueError):
            return False
    return False


def _delay_for(attempt: int, exc: Exception, base: float, cap: float) -> float:
    """
    Exponential backoff with full jitter, honouring Retry-After when the
    server supplies it. Jitter matters even for a single client: without it,
    a retry storm from one process lines every attempt up on the same
    boundary.
    """
    retry_after = None
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers:
        try:
            raw = headers.get("retry-after")
            if raw is not None:
                retry_after = float(raw)
        except (TypeError, ValueError):
            retry_after = None
    if retry_after is not None:
        return min(max(retry_after, 0.0), cap)
    return random.uniform(0, min(cap, base * (2 ** attempt)))


def call_with_retry(
    fn,
    *,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    base_delay: float = DEFAULT_BASE_DELAY,
    max_delay: float = DEFAULT_MAX_DELAY,
    sleep=time.sleep,
    on_retry=None,
):
    """
    Call `fn()` , retrying transient failures with backoff.

    Re-raises the last exception once attempts are exhausted, and re-raises
    immediately for anything not transient. `sleep` and `on_retry` are
    injectable so the tests do not have to wait out real backoff.
    """
    last = None
    for attempt in range(max_attempts):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - re-raised below
            last = exc
            if not _is_retryable(exc) or attempt == max_attempts - 1:
                raise
            delay = _delay_for(attempt, exc, base_delay, max_delay)
            if on_retry:
                on_retry(attempt + 1, delay, exc)
            sleep(delay)
    raise last  # unreachable, kept for clarity


# Non-retryable API failures, mapped to something a person can act on. The
# SDK raises these with a full traceback through httpx internals; a 401 in
# particular produced ~25 lines of stack ending in "API key is invalid",
# which buries the one sentence that matters under machinery the operator
# did not write and cannot fix.
_FRIENDLY = {
    "AuthenticationError": (
        "Your API key was rejected (HTTP 401).",
        [
            "Type it again: ./start, then Setup, or set ANTHROPIC_API_KEY. A missing character is the "
            "usual cause.",
            "Or it was revoked: create a new one at "
            "https://console.anthropic.com -> API keys -> Create Key.",
            "Keys are shown once at creation and cannot be retrieved later.",
        ],
    ),
    "PermissionDeniedError": (
        "Your API key does not have permission for this request (HTTP 403).",
        ["Check the key belongs to the right workspace, and that the model "
         "you selected is enabled for it."],
    ),
    "NotFoundError": (
        "The API rejected the model name (HTTP 404).",
        ["Check MODEL in agent.py / hunt.py against the current list at "
         "https://docs.claude.com/en/docs/about-claude/models/overview"],
    ),
    "BadRequestError": (
        "The API rejected the request as malformed (HTTP 400).",
        ["This is a bug in the agent rather than your setup - the message "
         "below says which field."],
    ),
}


# The SDK's own limits are ten minutes for each try and two more tries of its
# own. Around call_with_retry that came to more than an hour of silence when a
# connection went quiet (v1.14.0). One layer retries, and it says so.
CLIENT = {"timeout": 240.0, "max_retries": 0}

KEY_VAR = "ANTHROPIC_API_KEY"
KEY_PAGE = "https://console.anthropic.com -> API keys -> Create Key"


def ask_for_key(tries: int = 3) -> str:
    """
    Ask for the key without showing it. It goes into this process's environment
    and nowhere else, so it is gone when the program ends. Returns "" if none.
    """
    print(f"\nPaste your API key and press Enter. Nothing will show while you paste. It isn't saved.\n"
          f"No key yet? {KEY_PAGE}")
    for _ in range(tries):
        try:
            # Pasting from a web page or a chat brings quotes and spaces along.
            key = "".join(getpass.getpass("API key: ").split()).strip("'\"")
        except (EOFError, KeyboardInterrupt):
            print()
            return ""
        if not key:
            print(console.note("Nothing pasted, so the key is unchanged."))
            return ""
        if key.startswith("sk-ant-") and key.isascii() and len(key) > 30:
            os.environ[KEY_VAR] = key
            print(console.finding(f"Key set ({len(key)} characters)."))
            return key
        print(console.warn("That doesn't look like a whole key. It starts with sk-ant- and is about 100 "
                           "characters long. Try again."))
    return ""


def get_key() -> str:
    """The key from the environment, or asked for when someone is there to answer."""
    key = os.environ.get(KEY_VAR, "").strip()
    if key:
        return key
    if sys.stdin.isatty() and sys.stdout.isatty():
        return ask_for_key()
    print(f"[error] No API key. Set {KEY_VAR} first:\n"
          f"  read -rs {KEY_VAR} && export {KEY_VAR}\n"
          f"Paste the key at the blank line and press Enter. Or run ./start, which asks for it.")
    return ""


def explain(exc: Exception) -> str:
    """
    Render a non-retryable API failure as something actionable.

    Returns a multi-line string ready to print. Unknown errors still get the
    class name and message, so nothing is swallowed - the aim is to stop
    burying the useful sentence, not to hide the error.
    """
    name = type(exc).__name__
    title, hints = _FRIENDLY.get(
        name, (f"The API call failed: {name}.", ["See the message below."])
    )
    if "credit balance" in str(exc).lower():
        title, hints = "Your Anthropic account is out of credit.", [
            "Add some at https://console.anthropic.com -> Billing. $5 covers dozens of scans."]
    lines = [f"\n[error] {title}"]
    lines += [f"        - {h}" for h in hints]
    detail = str(exc).strip()
    if detail:
        first = detail.splitlines()[0][:300]
        lines.append(f"\n        API said: {first}")
    return "\n".join(lines)
