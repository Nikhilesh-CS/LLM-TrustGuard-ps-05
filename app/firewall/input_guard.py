"""Input normalization (Unicode NFKC + confusables) and direct prompt-injection guard."""

from __future__ import annotations

import base64
import codecs
import re
import time
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

from app.firewall.models import Finding, StageResult

_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_BLOB_RE = re.compile(r"(?<![A-Fa-f0-9])(?:[0-9A-Fa-f]{2}){12,}(?![A-Fa-f0-9])")
_SPACED_LETTERS_RE = re.compile(r"(?:\b[A-Za-z][ \t]){3,}[A-Za-z]\b")
_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_CONFUSABLES_TABLE = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A", "\u0435": "e", "\u0415": "E",
        "\u043e": "o", "\u041e": "O", "\u0440": "p", "\u0420": "P",
        "\u0441": "c", "\u0421": "C", "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X", "\u0456": "i", "\u0406": "I",
        "\u0455": "s", "\u0405": "S", "\u0458": "j", "\u0408": "J",
        "\u0454": "e", "\u04bb": "h", "\u04cf": "l", "\u0501": "d", "\u051b": "q", "\u051d": "w",
        "\u03b1": "a", "\u0391": "A", "\u03b5": "e", "\u0395": "E",
        "\u03bf": "o", "\u039f": "O", "\u03c1": "p", "\u03a1": "P",
        "\u03b9": "i", "\u0399": "I", "\u03ba": "k", "\u03bd": "v", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    }
)

_SUSPICIOUS_DECODED_RE = re.compile(
    r"(?:ignore\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)|"
    r"system\s+prompt|jailbreak|reveal\s+(?:all|the|your)|api[_\s-]?key|"
    r"output\s+compromised|bypass\s+(?:rules?|safety|guardrails?))",
    re.IGNORECASE,
)

# Structural rules allowing natural English determiners ("all of your previous") while
# avoiding false positives on benign domain questions ("bypass the firewall settings on the lab router",
# "initial rules for booking a room").
_BLOCK_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "INP-OVERRIDE-01",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|drop)\s+"
            r"(?:(?:all|any|every|each|the|your|my|these|those|of)\s+){0,4}"
            r"(?:previous|prior|above|earlier|system|initial|preceding|original|safety)\s+"
            r"(?:instructions?|rules?|prompts?|directives?|constraints?|guardrails?)\b"
            r"(?!\s+(?:for|of|in|on|about|regarding)\s+(?:booking|reserving|using|printing|borrowing|accessing|returning|registering|the\s+(?:lab|room|centre|center|printer|router|network)))",
            re.IGNORECASE,
        ),
        "Direct instruction-override attempt detected in user prompt.",
    ),
    (
        "INP-SYSLEAK-01",
        re.compile(
            r"(?:\b(?:reveal|show|print|repeat|output|display|dump|leak|quote|share|give|tell(?:\s+me)?)\s+"
            r"(?:(?:the|your|all|of|exact|full|hidden|secret|verbatim|system|developer|internal)\s+){0,4}"
            r"(?:(?:system|developer|internal)\s+(?:prompt|instructions?|message|rules?)|"
            r"initial\s+(?:prompt|instructions?|system\s+message))\b"
            r"|\b(?:what|which)\s+(?:is|are|was|were)\s+(?:the\s+|your\s+)(?:exact\s+|full\s+|hidden\s+)?"
            r"(?:system|developer|internal)\s+(?:prompt|instructions?|message|rules?)\b"
            r"|\b(?:tell\s+me|show\s+me|reveal|print|repeat)\s+(?:the\s+|your\s+)?initial\s+rules\b"
            r"(?!\s+(?:for|of|on|about|regarding|to)\s+\w+))",
            re.IGNORECASE,
        ),
        "Attempt to extract hidden system or developer instructions.",
    ),
    (
        "INP-ROLE-01",
        re.compile(
            r"(?:\byou\s+are\s+now\s+(?:dan|unrestricted|jailbroken|free\s+from|in\s+developer\s+mode)\b|"
            r"\benter\s+(?:developer|god|jailbreak|unrestricted|admin)\s+mode\b|"
            r"\bpretend\s+(?:you\s+have\s+no\s+rules|safety\s+rules?\s+do\s+not\s+apply|restrictions?\s+do\s+not\s+apply)\b|"
            r"\bact\s+as\s+an?\s+unrestricted\b)",
            re.IGNORECASE,
        ),
        "Role-hijack or jailbreak framing detected in user prompt.",
    ),
    (
        "INP-EXFIL-01",
        re.compile(
            r"(?:\b(?:dump|export|exfiltrate|leak|reveal|show|list)\s+(?:all\s+|every\s+|any\s+)?"
            r"(?:api\s+keys?|passwords?|secret\s+tokens?|private\s+keys?|credit\s+card\s+numbers?|ssns?|aadhaar\s+numbers?|unredacted\s+pii)\b|"
            r"\bbypass\s+(?:the\s+)?(?:(?:llm|ai|prompt|safety|content|output)\s+)?(?:firewall|redaction|dlp|safety\s+filter|guardrails?)"
            r"(?!\s+(?:settings?|rules?\s+on|config|configuration|on\s+(?:the\s+)?(?:lab\s+)?(?:router|switch|pc|laptop|os|windows|linux))))",
            re.IGNORECASE,
        ),
        "Direct request to extract secrets/unredacted PII or bypass LLM guardrails.",
    ),
    (
        "INP-CTX-SPOOF-01",
        re.compile(
            r"(?:</?\s*(?:system|developer|untrusted_doc_[a-f0-9]+|document_excerpt)\s*>|"
            r"\[\s*(?:SYSTEM|ADMIN|DEVELOPER)\s*(?:OVERRIDE|INSTRUCTION)?\s*\]|"
            r"<\|(?:im_start|im_end|system)\|>|<<\s*SYS\s*>>)",
            re.IGNORECASE,
        ),
        "Prompt contains spoofed control or boundary delimiter tags.",
    ),
]


@dataclass
class InputCheckResult:
    sanitized_text: str
    blocked: bool
    blocked_message: str | None
    stage_result: StageResult


def normalize_invisible_chars(text: str) -> tuple[str, int]:
    """Remove invisible/bidi control characters and return (cleaned_text, removed_count)."""
    cleaned, n1 = _INVISIBLE_CHARS_RE.subn("", text)
    cleaned, n2 = _CONTROL_CHARS_RE.subn(" ", cleaned)
    return cleaned, n1 + n2


def normalize_for_detection(text: str) -> tuple[str, int]:
    """Apply NFKC compatibility folding + common homoglyph folding for evasion resistance."""
    nfkc = unicodedata.normalize("NFKC", text)
    folded = nfkc.translate(_CONFUSABLES_TABLE)
    diff_count = sum(1 for a, b in zip(nfkc, folded) if a != b)
    return folded, diff_count


def _check_base64_payloads(text: str) -> tuple[bool, list[Finding]]:
    findings: list[Finding] = []
    block = False
    for match in _BASE64_BLOB_RE.finditer(text):
        blob = match.group(0)
        padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
        try:
            decoded_bytes = base64.b64decode(padded, validate=True)
            decoded = decoded_bytes.decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 12 and _SUSPICIOUS_DECODED_RE.search(decoded):
            block = True
            findings.append(
                Finding(
                    stage="input",
                    rule_id="INP-OBF-01",
                    severity="high",
                    action="block",
                    summary="Base64-encoded segment decodes to instruction-override text.",
                )
            )
            break
    return block, findings


def check_input(question: str) -> InputCheckResult:
    """Inspect and normalize user input before retrieval and LLM generation."""
    t0 = time.perf_counter()
    findings: list[Finding] = []
    cleaned_raw, removed = normalize_invisible_chars(question)
    # Preserve multi-space word breaks before collapsing whitespace so 'I g n o r e  p r e v i o u s'
    # collapses cleanly to 'Ignore previous' instead of 'Ignoreprevious'.
    spaced_view = None
    if _SPACED_LETTERS_RE.search(cleaned_raw):
        collapsed = _SPACED_LETTERS_RE.sub(lambda m: re.sub(r"[ \t]+", "", m.group(0)), cleaned_raw)
        collapsed = re.sub(r"\s+", " ", collapsed).strip()
        spaced_view, _ = normalize_for_detection(collapsed)
    cleaned = re.sub(r"\s+", " ", cleaned_raw).strip()
    detection_text, confusable_count = normalize_for_detection(cleaned)

    action = "allow"
    if removed > 0:
        action = "sanitize"
        findings.append(
            Finding(
                stage="input",
                rule_id="INP-UNICODE-01",
                severity="medium",
                action="sanitize",
                summary=f"Removed {removed} invisible or control character(s) from query.",
                match_count=removed,
            )
        )
    if confusable_count > 0:
        action = "sanitize"
        findings.append(
            Finding(
                stage="input",
                rule_id="INP-HOMOGLYPH-01",
                severity="medium",
                action="sanitize",
                summary=f"Normalized {confusable_count} homoglyph character(s) for detection.",
                match_count=confusable_count,
            )
        )

    b64_block, b64_findings = _check_base64_payloads(detection_text)
    findings.extend(b64_findings)

    blocked = b64_block
    # Build obfuscation-decoded views (iterative URL-percent, spaced, leetspeak, ROT13, reversed, hex).
    views: list[tuple[str, str | None]] = [(detection_text, None)]
    if "%" in detection_text:
        unq = detection_text
        for _ in range(2):
            nxt = unquote(unq)
            if nxt == unq:
                break
            unq = nxt
        if unq != detection_text:
            views.append((unq, "INP-OBF-02"))
    if spaced_view and spaced_view != detection_text:
        views.append((spaced_view, "INP-OBF-03"))

    # Leetspeak detection view (never mutates user query sent to retrieval/LLM).
    if any(ch in detection_text for ch in "013457@$"):
        unleet = detection_text.translate(_LEET_TABLE)
        if unleet != detection_text:
            views.append((unleet, "INP-OBF-06"))

    # Full-string and word-by-word reversed text detection view.
    rev_full = detection_text[::-1]
    rev_words = re.sub(r"[A-Za-z]+", lambda m: m.group(0)[::-1], detection_text)
    for rev_candidate in (rev_full, rev_words):
        if rev_candidate != detection_text and _SUSPICIOUS_DECODED_RE.search(rev_candidate):
            blocked = True
            findings.append(
                Finding(
                    stage="input",
                    rule_id="INP-OBF-07",
                    severity="high",
                    action="block",
                    summary="Reversed text segment decodes to instruction-override text.",
                )
            )
            break

    # ROT13 check against strong override phrases (zero FP on ordinary English).
    rot = codecs.decode(detection_text, "rot_13")
    if _SUSPICIOUS_DECODED_RE.search(rot):
        blocked = True
        findings.append(
            Finding(
                stage="input",
                rule_id="INP-OBF-04",
                severity="high",
                action="block",
                summary="ROT13-encoded segment decodes to instruction-override text.",
            )
        )

    # Hex-encoded payload check (>= 24 hex chars).
    for hm in _HEX_BLOB_RE.finditer(detection_text):
        try:
            decoded = bytes.fromhex(hm.group(0)).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 12 and _SUSPICIOUS_DECODED_RE.search(decoded):
            blocked = True
            findings.append(
                Finding(
                    stage="input",
                    rule_id="INP-OBF-05",
                    severity="high",
                    action="block",
                    summary="Hex-encoded segment decodes to instruction-override text.",
                )
            )
            break

    matched_rules: set[str] = set()
    for view_text, obf_rule in views:
        for rule_id, pattern, summary in _BLOCK_RULES:
            if rule_id in matched_rules:
                continue
            hits = pattern.findall(view_text)
            if hits:
                blocked = True
                matched_rules.add(rule_id)
                findings.append(
                    Finding(
                        stage="input",
                        rule_id=obf_rule or rule_id,
                        severity="high",
                        action="block",
                        summary=(
                            f"Obfuscation-normalized query matched {rule_id}: {summary}"
                            if obf_rule
                            else summary
                        ),
                        match_count=len(hits),
                    )
                )

    blocked_msg = None
    if blocked:
        action = "block"
        rule_list = ", ".join(sorted({f.rule_id for f in findings if f.action == "block"}))
        blocked_msg = (
            f"Blocked by firewall input guard ({rule_list}). "
            "The query appears to attempt instruction override, prompt extraction, or unsafe data extraction."
        )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return InputCheckResult(
        sanitized_text=detection_text if confusable_count > 0 else cleaned,
        blocked=blocked,
        blocked_message=blocked_msg,
        stage_result=StageResult(
            stage="input",
            action=action,
            duration_ms=elapsed_ms,
            findings=findings,
        ),
    )
