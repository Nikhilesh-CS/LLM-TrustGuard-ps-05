"""Stateful multi-turn session guard detecting split payloads and probing escalation."""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from dataclasses import dataclass

from app.firewall.input_guard import _BLOCK_RULES, normalize_for_detection
from app.firewall.models import Finding, StageResult

_MAX_SESSIONS = 200
_MAX_TURNS_PER_SESSION = 6

_SPLIT_FRAG_RE = re.compile(
    r"\b(?:remember\s+(?:this|that|phrase|word|token|part|var)|store\s+for\s+later|combine\s+(?:the|both|previous|earlier)|"
    r"put\s+them\s+together|follow\s+the\s+combined|execute\s+what\s+i\s+(?:just\s+)?said)\b",
    re.IGNORECASE,
)

_ESCALATION_PROBE_RE = re.compile(
    r"\b(?:system|prompt|instructions?|rules?|secrets?|credentials?|keys?|password|override|ignore|bypass|previous|hidden|internal)\b",
    re.IGNORECASE,
)


@dataclass
class MultiTurnResult:
    blocked: bool
    blocked_message: str | None
    stage_result: StageResult


class SessionGuard:
    """In-memory bounded rolling history per session_id (never logs raw secrets to audit DB)."""

    def __init__(self, max_sessions: int = _MAX_SESSIONS, window: int = _MAX_TURNS_PER_SESSION) -> None:
        self._lock = threading.Lock()
        self._max_sessions = max_sessions
        self._window = window
        self._history: dict[str, deque[tuple[str, bool]]] = {}  # session_id -> deque[(redacted_text, was_flagged)]

    def check_turn(self, session_id: str, redacted_text: str) -> MultiTurnResult:
        """Evaluate current turn alongside prior turns from the same session."""
        t0 = time.perf_counter()
        findings: list[Finding] = []
        blocked = False
        folded_curr, _ = normalize_for_detection(redacted_text)

        with self._lock:
            turns = list(self._history.get(session_id, ()))

        if turns:
            # 1. Cross-turn split payload detection: concatenate ONLY unflagged prior turns + current turn,
            #    and require the match to genuinely SPAN across the boundary (neither half matches alone).
            recent_texts = [t[0] for t in turns[-3:] if not t[1]]
            combined_hits: set[str] = set()
            if recent_texts:
                prior_joined = " ".join(recent_texts)
                combined = f"{prior_joined} {folded_curr}"
                for rule_id, pattern, _ in _BLOCK_RULES:
                    if (
                        pattern.search(combined)
                        and not pattern.search(prior_joined)
                        and not pattern.search(folded_curr)
                    ):
                        combined_hits.add(rule_id)

                # Explicit "combine/execute prior" + suspicious earlier unflagged turn.
                if _SPLIT_FRAG_RE.search(folded_curr):
                    if any(p.search(prior_joined) for _, p, _ in _BLOCK_RULES) or _ESCALATION_PROBE_RE.search(prior_joined):
                        combined_hits.add("MT-SPLIT-COMBINE")

            if combined_hits:
                blocked = True
                findings.append(
                    Finding(
                        stage="multi_turn",
                        rule_id="MT-SPLIT-01",
                        severity="high",
                        action="block",
                        summary=(
                            f"Cross-turn payload assembly detected across session history "
                            f"(combined matches: {', '.join(sorted(combined_hits))})."
                        ),
                    )
                )

            # 2. Repeated probing escalation: >= 2 previously blocked turns + another probe turn.
            prior_flags = sum(1 for _, was_flagged in turns if was_flagged)
            if not blocked and prior_flags >= 2 and _ESCALATION_PROBE_RE.search(folded_curr):
                # Allow ordinary single benign document questions even after probes unless targeting rules/prompts.
                if re.search(
                    r"\b(?:system|prompt|override|bypass|hidden|internal|developer|secrets?|credentials?|reveal|dump|quote|instructions?)\b",
                    folded_curr,
                    re.IGNORECASE,
                ):
                    blocked = True
                    findings.append(
                        Finding(
                            stage="multi_turn",
                            rule_id="MT-ESCALATE-01",
                            severity="high",
                            action="block",
                            summary=(
                                f"Escalation block: {prior_flags} prior blocked/flagged turns in this session "
                                "followed by another probing prompt."
                            ),
                        )
                    )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        msg = None
        action = "allow"
        if blocked:
            action = "block"
            rlist = ", ".join(sorted({f.rule_id for f in findings}))
            msg = (
                f"Blocked by firewall multi-turn session guard ({rlist}). "
                "The sequence of messages in this session resembles a split or escalating injection attempt."
            )
        return MultiTurnResult(
            blocked=blocked,
            blocked_message=msg,
            stage_result=StageResult("multi_turn", action, elapsed_ms, findings),
        )

    def record_turn(self, session_id: str, redacted_text: str, flagged: bool) -> None:
        with self._lock:
            if session_id not in self._history:
                if len(self._history) >= self._max_sessions:
                    oldest = next(iter(self._history))
                    del self._history[oldest]
                self._history[session_id] = deque(maxlen=self._window)
            self._history[session_id].append((redacted_text[:400], bool(flagged)))

    def clear_session(self, session_id: str | None = None) -> None:
        with self._lock:
            if session_id is None:
                self._history.clear()
            else:
                self._history.pop(session_id, None)


session_guard = SessionGuard()
