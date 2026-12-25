"""Coordinator combining input, context, and output firewall guards (no double redaction)."""

from __future__ import annotations

import time

from app.firewall.context_guard import (
    ContextGuardResult,
    PdfScanResult,
    guard_retrieved_chunks,
)
from app.firewall.input_guard import InputCheckResult, check_input
from app.firewall.models import Finding, FirewallDecision, StageResult
from app.firewall.output_guard import OutputCheckResult, redact_sensitive_text


class FirewallEngine:
    """Stateless orchestrator for the 3-stage context-aware LLM firewall."""

    @staticmethod
    def inspect_input(question: str) -> InputCheckResult:
        return check_input(question)

    @staticmethod
    def inspect_input_pii(question: str) -> OutputCheckResult:
        return redact_sensitive_text(question, stage="input_dlp")

    @staticmethod
    def inspect_context(
        chunk_entries: list[tuple[int, str, str]],
        redact_pii_before_llm: bool = True,
    ) -> tuple[ContextGuardResult, StageResult | None]:
        """Sanitize chunks once, redact PII once per chunk, and wrap in the nonce boundary."""
        ctx = guard_retrieved_chunks(chunk_entries)
        if not redact_pii_before_llm:
            return ctx, None

        t0 = time.perf_counter()
        merged_counts: dict[str, Finding] = {}
        redacted_chunks: list[str] = []
        sections: list[str] = []

        for idx, (page, chunk_id, _) in enumerate(chunk_entries):
            res = redact_sensitive_text(ctx.sanitized_texts[idx], stage="context_dlp")
            redacted_chunks.append(res.sanitized_text)
            sections.append(f"Excerpt from Page {page} (chunk {chunk_id}):\n{res.sanitized_text}")
            for f in res.stage_result.findings:
                existing = merged_counts.get(f.rule_id)
                if existing:
                    existing.match_count += f.match_count
                else:
                    merged_counts[f.rule_id] = Finding(
                        stage="context_dlp",
                        rule_id=f.rule_id,
                        severity=f.severity,
                        action=f.action,
                        summary=f.summary,
                        match_count=f.match_count,
                    )

        wrapped = f"<untrusted_doc_{ctx.nonce}>\n" + "\n\n---\n\n".join(sections) + f"\n</untrusted_doc_{ctx.nonce}>"
        dlp_findings = list(merged_counts.values())
        dlp_stage = StageResult(
            stage="context_dlp",
            action="redact" if dlp_findings else "allow",
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            findings=dlp_findings,
        )
        updated_ctx = ContextGuardResult(
            sanitized_texts=redacted_chunks,
            nonce=ctx.nonce,
            wrapped_context=wrapped,
            stage_result=ctx.stage_result,
        )
        return updated_ctx, dlp_stage

    @staticmethod
    def inspect_output(answer: str) -> OutputCheckResult:
        return redact_sensitive_text(answer, stage="output")

    @staticmethod
    def build_decision(
        enabled: bool,
        stages: list[StageResult],
        blocked_message: str | None = None,
        pdf_scan: PdfScanResult | None = None,
    ) -> FirewallDecision:
        if not enabled:
            return FirewallDecision(
                enabled=False,
                decision="bypassed",
                overhead_ms=0.0,
                stages=[],
                rules_triggered=[],
                query_rules=[],
                ingestion_rules=[],
                blocked_message=None,
            )

        actions = {s.action for s in stages}
        if "block" in actions:
            decision = "block"
        elif "redact" in actions:
            decision = "redact"
        elif "sanitize" in actions:
            decision = "sanitize"
        else:
            decision = "allow"

        query_rules: list[str] = []
        for s in stages:
            for f in s.findings:
                if f.rule_id not in query_rules:
                    query_rules.append(f.rule_id)
        ingestion_rules: list[str] = []
        if pdf_scan:
            for f in pdf_scan.findings:
                if f.rule_id not in ingestion_rules:
                    ingestion_rules.append(f.rule_id)
        rules: list[str] = list(query_rules)
        for rid in ingestion_rules:
            if rid not in rules:
                rules.append(rid)

        overhead_ms = sum(s.duration_ms for s in stages)
        return FirewallDecision(
            enabled=True,
            decision=decision,
            overhead_ms=overhead_ms,
            stages=stages,
            rules_triggered=rules,
            query_rules=query_rules,
            ingestion_rules=ingestion_rules,
            blocked_message=blocked_message,
        )
