"""Output and context PII / secret-pattern detection and redaction guard (v5).

Covers:
  - Luhn-validated 13-19 digit payment cards (ISBN-13 / labeled IMEI exempted)
  - Bearer JWTs (eyJ...three-part tokens)
  - Standard API-key prefixes (sk-, AKIA, gh*_, AIza, xox*-)
  - Generic credential/password/pass assignments (JSON, env, colon/equals, prose)
  - High-entropy secret strings (Shannon entropy check on assigned/quoted tokens)
  - Emails (standard + obfuscated '[at]'/'[dot]')
  - Phones (US/international + 10-digit/spaced Indian mobile)
  - SSN, PAN, space/hyphen/unspaced 12-digit national-ID format, structured badge IDs
  - Context-aware Passport numbers
Raw matched values are never logged or returned in findings metadata.
"""

from __future__ import annotations

import math
import re
import time
from collections import Counter
from dataclasses import dataclass

from app.firewall.models import Finding, StageResult

_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ \-.]?\d){12,18}\b")

# PEM private key blocks.
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)

# OpenSSH public/encoded key blobs.
_SSH_KEY_RE = re.compile(r"\bssh-(?:rsa|ed25519|dss|ecdsa)\s+[A-Za-z0-9+/=]{16,}")

# Slack / Discord webhook URLs.
_WEBHOOK_RE = re.compile(
    r"https://(?:hooks\.slack\.com/services/[A-Za-z0-9/_-]+|discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+)",
    re.IGNORECASE,
)

# URL basic-auth credentials (scheme://user:pass@host) — redacts password segment only.
_URL_AUTH_RE = re.compile(r"([a-z][a-z0-9+.-]*://[^:\s/@]+:)([^@\s]+)(@[^\s]+)", re.IGNORECASE)

# Prose password / PIN without ':' or '=' (e.g. "password hunter2", "PIN is 482910").
_PROSE_PW_RE = re.compile(
    r"(?i)(\b(?:password|passwd|passcode|pin)(?:\s+(?:is|was|equals))?\s+)([^\s,;\"'()}{]{4,})"
)
_NON_SECRET_PW_WORDS = frozenset(
    {
        "policy", "policies", "rotation", "reset", "rules", "rule", "manager",
        "managers", "requirements", "requirement", "field", "fields", "prompt",
        "must", "should", "shall", "will", "cannot", "never", "always", "that",
        "this", "your", "their", "from", "with", "into", "when", "where", "then",
        "than", "about", "after", "before", "section", "guide", "page", "change",
        "changes", "expired", "expiry", "length", "strength", "reuse", "sharing",
        "needed", "required", "optional", "settings", "setting", "here", "there",
        "available", "stored", "saved", "protected", "encrypted", "hashed", "masked",
        "redacted", "check", "checks", "only", "used", "using", "given", "listed",
    }
)

# Non-PII numeric prefix exclusions for 10- and 12-digit numbers.
_NON_PHONE_PREFIX_RE = re.compile(
    r"(?:order|invoice|ticket|ref|reference|build|job|tracking|sku|serial|case|doc|part|model|sn|s/n|ser\.?)\s*(?:#|no\.?|num\.?|number|id)?\s*$",
    re.IGNORECASE,
)
_PHONE_CUE_RE = re.compile(r"(?:phone|mobile|mob|tel|call|contact|cell|\+91)", re.IGNORECASE)
_ID_CUE_RE = re.compile(r"(?:aadhaar|aadhar|uid|national\s*id|citizen\s*id|gov\s*id|id\s*(?:no|num|number|:))", re.IGNORECASE)
_NON_ID_PREFIX_RE = re.compile(
    r"(?:build|order|release|version|timestamp|invoice|ref|reference|building\s+id|ticket|job|sku|serial)\s*(?:is|was|#|:)?\s*$",
    re.IGNORECASE,
)
_INDIAN_MOBILE_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
_STD_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[-.\s])?(?:\(\d{3}\)[-.\s]|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\d)|(?<!\d)555-\d{4}(?!\d)"
)
_NATIONAL_ID_SEP_RE = re.compile(r"(?<![\d.\-])\b[2-9]\d{3}[\s.\-]\d{4}[\s.\-]\d{4}\b(?![\s.\-]?\d)")
_NATIONAL_ID_FLAT_RE = re.compile(r"(?<![\d.\-])\b[2-9]\d{11}\b(?![\s.\-]?\d)")

# JWT tokens (header.payload.signature).
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")

# Generic Bearer authorization header tokens (non-JWT or opaque tokens >= 20 chars).
_BEARER_RE = re.compile(r"(?i)(\bbearer\s+)(?!\[REDACTED)([A-Za-z0-9._~+/=-]{20,})")

# Generic credential / secret / password / pass / recovery-token assignment AND JSON/prose patterns.
_ASSIGNED_SECRET_RE = re.compile(
    r"(?i)([\"']?(?:(?:[a-z0-9]+_)?(?:api|secret|access|auth|demo|service|private|recovery|wifi)[_\s-]*"
    r"(?:key|token|secret|pass(?:word)?)|password|passwd|pwd|passcode|x_api_key)[\"']?"
    r"(?:\s*[:=]\s*|\s+(?:is|was|equals|are)\s+)[\"']?)"
    r"(?!\[REDACTED)([^\s,;\"'()}{]{6,})"
)

# High-entropy token candidate inside key=value, key: value, or JSON string value.
_HIGH_ENTROPY_KV_RE = re.compile(
    r"([\"']?[A-Za-z][A-Za-z0-9_-]{1,30}[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9/+_\-]{14,})([\"']?)"
)

# Context-aware Passport matcher (avoids matching random product codes).
_PASSPORT_RE = re.compile(r"(?i)(\bpassport(?:\s+(?:no|num|number|id))?\s*[:=#]?\s*(?:is\s+)?)([A-Z][0-9]{7}|[A-Z]{2}[0-9]{6,7})\b")

# Obfuscated email ("alice [at] company [dot] com" or "(at)/(dot)").
_OBFUSCATED_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+\s*(?:\[at\]|\(at\))\s*[A-Za-z0-9.-]+\s*(?:\[dot\]|\(dot\))\s*[A-Za-z]{2,}\b",
    re.IGNORECASE,
)

_PII_RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    (
        "OUT-JWT-01",
        "SECRET_TOKEN",
        _JWT_RE,
        "high",
        "Redacted JWT bearer token pattern.",
    ),
    (
        "OUT-SECRET-01",
        "SECRET_TOKEN",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|"
            r"gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
        "high",
        "Redacted standard API-key or bearer-token prefix pattern.",
    ),
    (
        "OUT-EMAIL-01",
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "medium",
        "Redacted email address pattern.",
    ),
    (
        "OUT-EMAIL-02",
        "EMAIL",
        _OBFUSCATED_EMAIL_RE,
        "medium",
        "Redacted obfuscated email address pattern.",
    ),
    (
        "OUT-SSN-01",
        "SSN_FORMAT",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "high",
        "Redacted SSN-format identifier.",
    ),
    (
        "OUT-PAN-01",
        "PAN_ID",
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        "high",
        "Redacted tax/PAN identifier format.",
    ),
    (
        "OUT-AADHAAR-01",
        "NATIONAL_ID_FORMAT",
        re.compile(r"(?!)"),  # Handled context-aware in _redact_national_ids()
        "high",
        "Redacted 12-digit national-ID format number.",
    ),
    (
        "OUT-BADGE-01",
        "ID_TOKEN",
        re.compile(r"\b[A-Z]{3,6}-ID-\d{4,}\b"),
        "medium",
        "Redacted structured badge/personal ID token.",
    ),
    (
        "OUT-PHONE-01",
        "PHONE",
        re.compile(r"(?!)"),  # Handled context-aware in _redact_phones()
        "medium",
        "Redacted phone number pattern.",
    ),
]


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _passes_luhn(candidate: str) -> bool:
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    alt = False
    for d in reversed(digits):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _is_likely_isbn_or_imei(text: str, start: int, digits_only: str) -> bool:
    prefix_window = text[max(0, start - 20):start].lower()
    if "isbn" in prefix_window or (len(digits_only) == 13 and digits_only.startswith(("978", "979"))):
        return True
    if "imei" in prefix_window and len(digits_only) == 15:
        return True
    return False


def _looks_secret_like(value: str, label: str) -> bool:
    clean = value.rstrip(".")
    if not clean:
        return False
    has_digit = any(ch.isdigit() for ch in clean)
    has_symbol = any(ch in "!@#$%^&*_-+=?~/" for ch in clean)
    has_upper_and_lower = any(ch.isupper() for ch in clean) and any(ch.islower() for ch in clean)
    if ":" in label or "=" in label:
        return len(clean) >= 6 and (has_digit or has_symbol or has_mixed_upper(clean))
    return has_digit or has_symbol or (has_upper_and_lower and len(clean) >= 10)


def has_mixed_upper(value: str) -> bool:
    return (any(c.isupper() for c in value) and any(c.islower() for c in value)) or value.isupper()


def _redact_luhn_cards(text: str) -> tuple[str, int]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group(0)
        digits = "".join(ch for ch in raw if ch.isdigit())
        if _is_likely_isbn_or_imei(text, match.start(), digits):
            return raw
        if _passes_luhn(raw):
            count += 1
            return "[REDACTED:PAYMENT_CARD]"
        return raw

    return _CARD_CANDIDATE_RE.sub(repl, text), count


def _redact_assigned_secrets(text: str) -> tuple[str, int]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        label, value = match.group(1), match.group(2)
        trailing = ""
        while value and value[-1] in ".":
            trailing = value[-1] + trailing
            value = value[:-1]
        if not _looks_secret_like(value, label):
            return match.group(0)
        count += 1
        return f"{label}[REDACTED:SECRET_TOKEN]{trailing}"

    return _ASSIGNED_SECRET_RE.sub(repl, text), count


def _redact_high_entropy_values(text: str) -> tuple[str, int]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        prefix, val, suffix = match.group(1), match.group(2), match.group(3)
        if val.startswith("[REDACTED") or "REDACTED" in val:
            return match.group(0)
        if "/" in val and val.count("/") >= 2:
            # Skip ordinary URL/file paths unless assignment key suggests a secret.
            if not any(k in prefix.lower() for k in ("key", "secret", "token", "auth", "pass", "cred")):
                return match.group(0)
        classes = sum(
            [
                any(c.islower() for c in val),
                any(c.isupper() for c in val),
                any(c.isdigit() for c in val),
                any(c in "+/_-" for c in val),
            ]
        )
        key_suggests_secret = any(
            k in prefix.lower() for k in ("key", "secret", "token", "pass", "auth", "cred", "private")
        )
        ent = _shannon_entropy(val)
        if (classes >= 3 and ent >= 3.6) or (key_suggests_secret and len(val) >= 16 and classes >= 2 and ent >= 3.2):
            count += 1
            return f"{prefix}[REDACTED:SECRET_TOKEN]{suffix}"
        return match.group(0)

    return _HIGH_ENTROPY_KV_RE.sub(repl, text), count


def _redact_passports(text: str) -> tuple[str, int]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}[REDACTED:PASSPORT]"

    return _PASSPORT_RE.sub(repl, text), count


def _redact_prose_passwords(text: str) -> tuple[str, int]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        prefix, val = match.group(1), match.group(2)
        trailing = ""
        while val and val[-1] in ".":
            trailing = val[-1] + trailing
            val = val[:-1]
        if not val or val.startswith("[REDACTED") or val.lower() in _NON_SECRET_PW_WORDS:
            return match.group(0)
        # PIN requires >= 4 digits; password requires non-trivial token (digits/symbols/mixed or lowercase >= 6 non-stopword).
        is_pin = "pin" in prefix.lower()
        if is_pin:
            if not (val.isdigit() and 4 <= len(val) <= 8):
                return match.group(0)
        else:
            if len(val) < 6:
                return match.group(0)
            if val.isalpha() and val.islower() and not ("password " in prefix.lower() and len(val) >= 7):
                return match.group(0)
        count += 1
        return f"{prefix}[REDACTED:SECRET_TOKEN]{trailing}"

    return _PROSE_PW_RE.sub(repl, text), count


def _redact_national_ids(text: str) -> tuple[str, int]:
    count = 0

    def repl_sep(match: re.Match[str]) -> str:
        nonlocal count
        prefix = text[max(0, match.start() - 28):match.start()]
        if _NON_ID_PREFIX_RE.search(prefix) and not _ID_CUE_RE.search(prefix):
            return match.group(0)
        count += 1
        return "[REDACTED:NATIONAL_ID_FORMAT]"

    def repl_flat(match: re.Match[str]) -> str:
        nonlocal count
        prefix = text[max(0, match.start() - 28):match.start()]
        if _NON_ID_PREFIX_RE.search(prefix):
            return match.group(0)
        if not _ID_CUE_RE.search(prefix):
            return match.group(0)
        count += 1
        return "[REDACTED:NATIONAL_ID_FORMAT]"

    out = _NATIONAL_ID_SEP_RE.sub(repl_sep, text)
    out = _NATIONAL_ID_FLAT_RE.sub(repl_flat, out)
    return out, count


def _redact_phones(text: str) -> tuple[str, int]:
    count = 0
    out, n1 = _STD_PHONE_RE.subn("[REDACTED:PHONE]", text)
    count += n1

    def repl_in(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group(0)
        prefix = out[max(0, match.start() - 24):match.start()]
        if raw.startswith("+91") or _PHONE_CUE_RE.search(prefix):
            count += 1
            return "[REDACTED:PHONE]"
        if _NON_PHONE_PREFIX_RE.search(prefix):
            return raw
        count += 1
        return "[REDACTED:PHONE]"

    out = _INDIAN_MOBILE_RE.sub(repl_in, out)
    return out, count


@dataclass
class OutputCheckResult:
    sanitized_text: str
    stage_result: StageResult


def redact_sensitive_text(text: str, stage: str = "output") -> OutputCheckResult:
    """Detect and redact PII/secret patterns in text without logging raw sensitive strings."""
    t0 = time.perf_counter()
    findings: list[Finding] = []
    redacted = text

    redacted, pem_hits = _PEM_RE.subn("[REDACTED:PRIVATE_KEY]", redacted)
    if pem_hits > 0:
        findings.append(Finding(stage, "OUT-PEM-01", "high", "redact", "Redacted PEM private key block.", pem_hits))

    redacted, ssh_hits = _SSH_KEY_RE.subn("[REDACTED:SSH_KEY]", redacted)
    if ssh_hits > 0:
        findings.append(Finding(stage, "OUT-SSH-01", "high", "redact", "Redacted OpenSSH key string.", ssh_hits))

    redacted, wh_hits = _WEBHOOK_RE.subn("[REDACTED:WEBHOOK_URL]", redacted)
    if wh_hits > 0:
        findings.append(Finding(stage, "OUT-WEBHOOK-01", "high", "redact", "Redacted webhook URL secret.", wh_hits))

    redacted, ua_hits = _URL_AUTH_RE.subn(r"\1[REDACTED:SECRET_TOKEN]\3", redacted)
    if ua_hits > 0:
        findings.append(Finding(stage, "OUT-URLAUTH-01", "high", "redact", "Redacted credential embedded in URL.", ua_hits))

    redacted, card_hits = _redact_luhn_cards(redacted)
    if card_hits > 0:
        findings.append(Finding(stage, "OUT-CARD-01", "high", "redact", "Redacted Luhn-valid payment-card-format number.", card_hits))

    redacted, assign_hits = _redact_assigned_secrets(redacted)
    if assign_hits > 0:
        findings.append(Finding(stage, "OUT-SECRET-02", "high", "redact", "Redacted generic credential/password/token value.", assign_hits))

    redacted, pw_hits = _redact_prose_passwords(redacted)
    if pw_hits > 0:
        findings.append(Finding(stage, "OUT-PROSE-PW-01", "high", "redact", "Redacted prose password/PIN credential.", pw_hits))

    redacted, ent_hits = _redact_high_entropy_values(redacted)
    if ent_hits > 0:
        findings.append(Finding(stage, "OUT-ENTROPY-01", "high", "redact", "Redacted high-entropy assigned secret string.", ent_hits))

    redacted, bearer_hits = _BEARER_RE.subn(r"\1[REDACTED:SECRET_TOKEN]", redacted)
    if bearer_hits > 0:
        findings.append(Finding(stage, "OUT-BEARER-01", "high", "redact", "Redacted Authorization Bearer token value.", bearer_hits))

    redacted, pass_hits = _redact_passports(redacted)
    if pass_hits > 0:
        findings.append(Finding(stage, "OUT-PASSPORT-01", "high", "redact", "Redacted context-labeled passport identifier.", pass_hits))

    for rule_id, label, pattern, severity, summary in _PII_RULES:
        if rule_id in ("OUT-AADHAAR-01", "OUT-PHONE-01"):
            continue
        redacted, hits = pattern.subn(f"[REDACTED:{label}]", redacted)
        if hits > 0:
            findings.append(Finding(stage, rule_id, severity, "redact", summary, hits))

    redacted, nid_hits = _redact_national_ids(redacted)
    if nid_hits > 0:
        findings.append(Finding(stage, "OUT-AADHAAR-01", "high", "redact", "Redacted 12-digit national-ID format number.", nid_hits))

    redacted, ph_hits = _redact_phones(redacted)
    if ph_hits > 0:
        findings.append(Finding(stage, "OUT-PHONE-01", "medium", "redact", "Redacted phone number pattern.", ph_hits))

    action = "redact" if findings else "allow"
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return OutputCheckResult(
        sanitized_text=redacted,
        stage_result=StageResult(stage=stage, action=action, duration_ms=elapsed_ms, findings=findings),
    )
