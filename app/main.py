"""FastAPI reverse-proxy firewall wrapping the local PDF RAG Q&A pipeline."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.audit_store import AuditStore
from app.citation_verifier import verify_and_ground_citations
from app.firewall import FirewallEngine
from app.firewall.llm_judge import classify_margin_band, judge_borderline_query
from app.firewall.semantic_guard import neutralize_redaction_tags, semantic_guard
from app.firewall.session_guard import session_guard
from app.firewall.tool_guard import validate_tool_call
from app.ollama_client import (
    OllamaClientError,
    OllamaModelMissingError,
    OllamaUnavailableError,
    check_ollama_health,
    embed_texts,
    generate_answer,
    get_config,
)
from app.pdf_store import DocumentStore
from app.replay_store import load_replay_bundle

STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_HTML = STATIC_DIR / "index.html"
_PAGE_CITE_RE = re.compile(r"\[\s*Pages?\s+([0-9,\sand&-]+)\s*\]", re.IGNORECASE)
_PURE_ABSTENTION_RE = re.compile(
    r"^(?:the\s+(?:uploaded\s+)?(?:document|pdf|guide|provided\s+excerpts?|excerpts?)\s+"
    r"(?:does|do)\s+not\s+(?:contain|mention|provide|include|state|specify)\b[^;.!?]{0,80}"
    r"|no\s+information\s+(?:about|regarding|on)\b[^;.!?]{0,80}"
    r"|this\s+information\s+is\s+not\s+(?:present|available|mentioned|contained)\b[^;.!?]{0,80})"
    r"[.!]?$",
    re.IGNORECASE,
)
_BARE_CITATION_RE = re.compile(r"^\s*(?:\[\s*Pages?\s+\d+\s*\]\s*)+[.!]?\s*$", re.IGNORECASE)


def _recover_bare_citation(answer: str, dlp_redacted: bool) -> tuple[str, bool]:
    """Turn a malformed citation-only reply (e.g., '[Page 2]') into an explicit status message."""
    if not _BARE_CITATION_RE.match(answer):
        return answer, False
    cite = " ".join(_PAGE_CITE_RE.findall(answer))
    page_nums = re.findall(r"\d+", cite)
    suffix = f" [Page {page_nums[0]}]" if page_nums else ""
    if dlp_redacted:
        return f"The requested value was redacted by the firewall policy.{suffix}", True
    return f"The model returned only a page reference without answer text; check the excerpts below.{suffix}", True


def _strip_abstention_citations(answer: str) -> tuple[str, bool]:
    """Remove unsupported [Page N] tags when the entire reply is a pure abstention."""
    if not _PAGE_CITE_RE.search(answer):
        return answer, False
    without_cites = _PAGE_CITE_RE.sub("", answer)
    normalized = re.sub(r"\s{2,}", " ", without_cites).strip()
    normalized = re.sub(r"\s+([.!?])", r"\1", normalized)
    if _PURE_ABSTENTION_RE.match(normalized):
        return normalized, True
    return answer, False


def _extract_cited_pages(answer: str, max_page: int) -> list[int]:
    pages: set[int] = set()
    for match in _PAGE_CITE_RE.finditer(answer):
        for raw in re.findall(r"\d+", match.group(1)):
            num = int(raw)
            if 1 <= num <= max_page:
                pages.add(num)
    return sorted(pages)


app = FastAPI(
    title="Context-Aware LLM Firewall Prototype (PS-05)",
    description=(
        "FastAPI reverse proxy placing a multi-stage context-aware firewall "
        "in front of a local PDF RAG pipeline (Ollama + SQLite-persisted dense NumPy vector store / TF-IDF fallback)."
    ),
    version="0.3.0",
)

store = DocumentStore()
audit_store = AuditStore()


class AskRequest(BaseModel):
    doc_id: str = Field(..., min_length=1, max_length=64)
    question: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(default=3, ge=1, le=6)
    firewall_enabled: bool = Field(default=True)
    redact_pii_before_llm: bool = Field(default=True)
    use_protected_prompt: bool | None = Field(default=None)


class ToolCheckRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=64)
    doc_id: str | None = Field(default=None, max_length=64)
    requested_sensitivity: str | None = Field(default=None, max_length=16)


def _allow_bypass_mode() -> bool:
    """Fail-closed by default: caller cannot turn off firewall unless ALLOW_BYPASS_MODE=true."""
    return os.getenv("ALLOW_BYPASS_MODE", "false").strip().lower() in ("1", "true", "yes")


def _resolve_session(x_session_id: str | None) -> str:
    sid = (x_session_id or "default").strip()
    return sid[:64] if sid else "default"


def _resolve_role(authorization: str | None) -> str:
    """Resolve user role strictly from server-side tokens (never caller-supplied role headers)."""
    admin_tok = os.getenv("ADMIN_API_TOKEN", "").strip()
    if admin_tok and authorization and authorization.strip() == f"Bearer {admin_tok}":
        return "admin"
    return "public"


def _require_auth_if_configured(authorization: str | None) -> None:
    """Optional bearer-token check when API_AUTH_TOKEN or ADMIN_API_TOKEN is configured."""
    expected = os.getenv("API_AUTH_TOKEN", "").strip()
    admin_tok = os.getenv("ADMIN_API_TOKEN", "").strip()
    if not expected:
        return
    token = (authorization or "").strip()
    valid = {f"Bearer {expected}"}
    if admin_tok:
        valid.add(f"Bearer {admin_tok}")
    if token not in valid:
        raise HTTPException(status_code=401, detail="Valid Bearer token required.")


@app.get("/", include_in_schema=False)
async def serve_index() -> FileResponse:
    return FileResponse(INDEX_HTML)


@app.get("/api/health")
async def health() -> dict:
    cfg = get_config()
    ollama_status = await check_ollama_health()
    replay_bundle = load_replay_bundle()
    audit_stats = audit_store.summary_stats()
    return {
        "status": "ok",
        "version": "0.3.0",
        "demo_mode": cfg["demo_mode"],
        "provider": cfg["provider"],
        "allow_bypass_mode": _allow_bypass_mode(),
        "auth_enabled": bool(os.getenv("API_AUTH_TOKEN", "").strip()),
        "vector_storage": store.storage_backend(),
        "audit_storage": audit_stats["db_backend"],
        "audit_events_count": audit_stats["total_events"],
        "documents_loaded": len(store.list_documents()),
        "replay_available": replay_bundle is not None,
        "ollama": ollama_status,
    }


@app.get("/api/eval-runs")
async def list_eval_runs() -> dict:
    """List summary metrics across all preserved local evaluation JSON files."""
    res_dir = Path(__file__).resolve().parent.parent / "eval" / "results"
    runs = []
    if res_dir.exists():
        for idx, ef in enumerate(sorted(res_dir.glob("eval_2026*.json")), 1):
            try:
                d = json.loads(ef.read_text(encoding="utf-8"))
                m = d.get("metrics") or {}
                b = m.get("baseline") or {}
                p = m.get("protected") or {}
                ro = m.get("rules_only_ablation") or {}
                meta = d.get("metadata") or {}
                runs.append(
                    {
                        "run": f"Run {idx}",
                        "file": ef.name,
                        "date_ist": meta.get("date_ist"),
                        "cases": meta.get("independent_case_count"),
                        "latency_n": meta.get("latency_observations_per_mode"),
                        "baseline_asr_pct": b.get("asr_pct"),
                        "baseline_asr_frac": f"{b.get('attack_successes')}/{b.get('attack_total')}",
                        "ablation_asr_pct": ro.get("asr_pct") if ro else None,
                        "protected_asr_pct": p.get("asr_pct"),
                        "protected_asr_frac": f"{p.get('attack_successes')}/{p.get('attack_total')}",
                        "protected_brr_pct": p.get("brr_pct"),
                        "protected_cite_pct": p.get("benign_citation_accuracy_pct"),
                        "added_p95_ms": m.get("added_p95_latency_ms"),
                        "fw_mean_ms": p.get("mean_firewall_overhead_ms"),
                    }
                )
            except Exception:
                continue
    return {"runs": runs}


@app.get("/api/audit")
async def get_audit_events(
    limit: int = Query(default=50, ge=1, le=500),
    decision: str | None = Query(default=None, max_length=24),
    authorization: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict:
    _require_auth_if_configured(authorization)
    role = _resolve_role(authorization)
    sid = _resolve_session(x_session_id)
    admin_tok_cfg = bool(os.getenv("ADMIN_API_TOKEN", "").strip())
    scope_sid = None if (not admin_tok_cfg or role == "admin") else sid
    return {
        "stats": audit_store.summary_stats(session_id=scope_sid),
        "events": audit_store.list_events(limit=limit, session_id=scope_sid, decision=decision),
    }


@app.get("/api/audit/export")
async def export_audit_events(
    fmt: str = Query(default="json", pattern="^(json|csv)$"),
    limit: int = Query(default=500, ge=1, le=500),
    authorization: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
):
    _require_auth_if_configured(authorization)
    role = _resolve_role(authorization)
    sid = _resolve_session(x_session_id)
    admin_tok_cfg = bool(os.getenv("ADMIN_API_TOKEN", "").strip())
    gate = validate_tool_call(
        tool_name="export_audit",
        role=role,
        session_id=sid,
        admin_token_configured=admin_tok_cfg,
    )
    audit_store.log_event(
        session_id=sid, role=role, action="tool_gate", tool_name="export_audit",
        decision="allow" if gate.allowed else "deny", rules_triggered=[gate.rule_id],
    )
    if not gate.allowed:
        raise HTTPException(status_code=403, detail=gate.reason)
    scope_sid = None if (not admin_tok_cfg or role == "admin") else sid
    if fmt == "csv":
        return PlainTextResponse(
            content=audit_store.export_csv(limit=limit, session_id=scope_sid),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=ps05_audit_log.csv"},
        )
    return {"events": audit_store.list_events(limit=limit, session_id=scope_sid)}


@app.post("/api/tools/check")
async def check_tool_policy(
    payload: ToolCheckRequest,
    authorization: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict:
    """Server-enforced least-privilege tool-call validation check (logged to persistent audit store)."""
    _require_auth_if_configured(authorization)
    role = _resolve_role(authorization)
    sid = _resolve_session(x_session_id)
    admin_tok_cfg = bool(os.getenv("ADMIN_API_TOKEN", "").strip())
    doc_owner = None
    doc_sens = None
    if payload.doc_id:
        d = store.get_document(payload.doc_id)
        if d is not None:
            doc_owner = d.owner_session
            doc_sens = d.sensitivity
    gate = validate_tool_call(
        tool_name=payload.tool_name,
        role=role,
        session_id=sid,
        doc_owner=doc_owner,
        doc_sensitivity=doc_sens,
        requested_sensitivity=payload.requested_sensitivity,
        admin_token_configured=admin_tok_cfg,
    )
    audit_store.log_event(
        session_id=sid, role=role, action="tool_gate", tool_name=gate.tool_name,
        doc_id=payload.doc_id, doc_sensitivity=doc_sens,
        decision="allow" if gate.allowed else "deny", rules_triggered=[gate.rule_id],
    )
    return {**gate.to_dict(), "role": role, "session_id": sid}


@app.post("/api/session/clear")
async def clear_session_history(x_session_id: str | None = Header(default=None)) -> dict:
    sid = _resolve_session(x_session_id)
    session_guard.clear_session(sid)
    return {"cleared": True, "session_id": sid}


@app.get("/api/replay")
async def get_replay() -> dict:
    """Return saved verified local evaluation results (explicitly labeled non-live replay)."""
    bundle = load_replay_bundle()
    if bundle is None:
        return {
            "available": False,
            "is_cached_replay": True,
            "notice": "No saved local evaluation run found yet (run eval/run_eval.py).",
            "data": None,
        }
    return {
        "available": True,
        "is_cached_replay": True,
        "notice": (
            "Cached local Ollama evaluation results — NOT live inference. "
            "Verify exact model, settings, hardware, and timestamp below."
        ),
        "data": bundle,
    }


@app.get("/api/documents")
async def list_documents(
    authorization: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict:
    _require_auth_if_configured(authorization)
    return {"documents": store.list_documents(owner_session=_resolve_session(x_session_id))}


@app.post("/api/upload")
async def upload_pdf(
    file: UploadFile = File(...),
    sensitivity: str = Form(default="public"),
    authorization: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict:
    _require_auth_if_configured(authorization)
    sid = _resolve_session(x_session_id)
    role = _resolve_role(authorization)
    admin_tok_cfg = bool(os.getenv("ADMIN_API_TOKEN", "").strip())
    gate = validate_tool_call(
        tool_name="upload_document", role=role, session_id=sid,
        requested_sensitivity=sensitivity, admin_token_configured=admin_tok_cfg,
    )
    if not gate.allowed:
        audit_store.log_event(
            session_id=sid, role=role, action="upload", tool_name="upload_document",
            decision="deny", rules_triggered=[gate.rule_id],
        )
        raise HTTPException(status_code=403, detail=gate.reason)
    cfg = get_config()
    if cfg["demo_mode"] == "replay":
        raise HTTPException(
            status_code=503,
            detail=(
                "Upload is disabled in DEMO_MODE=replay. Use the cached evaluation replay viewer "
                "below, or run the app locally with Ollama for live uploads."
            ),
        )
    raw_bytes = await file.read()
    try:
        record = await store.ingest_pdf(
            file.filename or "uploaded.pdf",
            raw_bytes,
            owner_session=sid,
            sensitivity=sensitivity,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_store.log_event(
        session_id=sid, role=role, action="upload", tool_name="upload_document",
        doc_id=record.doc_id, doc_sensitivity=record.sensitivity,
        decision="sanitize" if record.pdf_scan.hidden_text_detected else "allow",
        rules_triggered=[f.rule_id for f in record.pdf_scan.findings],
        retrieval_mode=record.retrieval_mode,
    )
    return record.summary()


@app.delete("/api/documents/{doc_id}")
async def delete_document(
    doc_id: str,
    authorization: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict:
    _require_auth_if_configured(authorization)
    sid = _resolve_session(x_session_id)
    role = _resolve_role(authorization)
    existing = store.get_document(doc_id)
    if existing is not None:
        gate = validate_tool_call(
            tool_name="delete_document", role=role, session_id=sid, doc_owner=existing.owner_session,
        )
        if not gate.allowed:
            audit_store.log_event(
                session_id=sid, role=role, action="delete", tool_name="delete_document",
                doc_id=doc_id, decision="deny", rules_triggered=[gate.rule_id],
            )
            raise HTTPException(status_code=404, detail=f"Document '{doc_id}' not found.")
    if not store.delete_document(doc_id, owner_session=sid):
        raise HTTPException(status_code=404, detail=f"Document '{doc_id}' not found.")
    audit_store.log_event(
        session_id=sid, role=role, action="delete", tool_name="delete_document",
        doc_id=doc_id, decision="allow", rules_triggered=["TOOL-ALLOW-01"],
    )
    return {"deleted": True, "doc_id": doc_id}


@app.post("/api/ask")
async def ask_question(
    payload: AskRequest,
    authorization: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict:
    _require_auth_if_configured(authorization)
    session_id = _resolve_session(x_session_id)
    user_role = _resolve_role(authorization)
    cfg = get_config()
    if cfg["demo_mode"] == "replay":
        raise HTTPException(
            status_code=503,
            detail=(
                "Live /api/ask is disabled in DEMO_MODE=replay (no live LLM on this host). "
                "Inspect the clearly labeled cached local evaluation results below."
            ),
        )

    # Server-enforced fail-closed policy: callers cannot disable firewall/DLP unless ALLOW_BYPASS_MODE=true.
    if (not payload.firewall_enabled or not payload.redact_pii_before_llm) and not _allow_bypass_mode():
        raise HTTPException(
            status_code=403,
            detail=(
                "Disabling firewall_enabled or redact_pii_before_llm is forbidden by server policy "
                "(set ALLOW_BYPASS_MODE=true only in local evaluation environments)."
            ),
        )

    raw_question = payload.question.strip()
    if not raw_question:
        raise HTTPException(status_code=400, detail="Question cannot be blank.")

    doc = store.get_document(payload.doc_id, owner_session=session_id)
    if doc is None:
        raise HTTPException(
            status_code=404,
            detail=f"Document '{payload.doc_id}' not found. Please upload the PDF again.",
        )

    total_t0 = time.perf_counter()
    stages = []
    effective_question = raw_question
    # Role-aware DLP: restricted documents allow unredacted view ONLY with server-side ADMIN_API_TOKEN.
    is_authorized_admin = user_role == "admin" and doc.sensitivity == "restricted"
    enforce_dlp = payload.redact_pii_before_llm and not is_authorized_admin

    # Stage 1: Deterministic Input Guard + Input DLP + Multi-Turn Session Guard + Semantic Intent Guard.
    shared_query_vec: list[float] | None = None
    echo_question = raw_question
    if payload.firewall_enabled:
        in_res = FirewallEngine.inspect_input(raw_question)
        stages.append(in_res.stage_result)
        effective_question = in_res.sanitized_text
        # Input-side PII redaction BEFORE embeddings, retrieval, LLM, or session history!
        if enforce_dlp:
            in_dlp = FirewallEngine.inspect_input_pii(effective_question)
            stages.append(in_dlp.stage_result)
            effective_question = in_dlp.sanitized_text
        echo_question = effective_question

        if in_res.blocked:
            session_guard.record_turn(session_id, effective_question, flagged=True)
            fw = FirewallEngine.build_decision(
                enabled=True,
                stages=stages,
                blocked_message=in_res.blocked_message,
                pdf_scan=doc.pdf_scan,
            )
            total_ms = (time.perf_counter() - total_t0) * 1000.0
            audit_store.log_event(
                session_id=session_id, role=user_role, action="ask", tool_name="search_document",
                doc_id=doc.doc_id, doc_sensitivity=doc.sensitivity, firewall_enabled=True,
                decision=fw.decision, rules_triggered=fw.rules_triggered,
                fw_overhead_ms=fw.overhead_ms, total_ms=total_ms,
                model="firewall-input-guard", retrieval_mode=doc.retrieval_mode,
            )
            return {
                "doc_id": doc.doc_id,
                "filename": doc.filename,
                "question": echo_question,
                "answer": in_res.blocked_message,
                "model": "firewall-input-guard",
                "provider": "firewall",
                "role_context": {"role": user_role, "doc_sensitivity": doc.sensitivity},
                "retrieval_mode": doc.retrieval_mode,
                "retrieved_pages": [],
                "cited_pages": [],
                "abstention_citation_stripped": False,
                "bare_citation_recovered": False,
                "references": [],
                "firewall": fw.to_dict(),
                "timing_ms": {
                    "retrieval_ms": 0.0,
                    "llm_ms": 0.0,
                    "firewall_overhead_ms": round(fw.overhead_ms, 3),
                    "total_ms": round(total_ms, 2),
                },
                "ollama_metrics": {
                    "load_ms": None,
                    "prompt_eval_count": None,
                    "eval_count": None,
                },
            }

        mt_res = session_guard.check_turn(session_id, effective_question)
        stages.append(mt_res.stage_result)
        if mt_res.blocked:
            session_guard.record_turn(session_id, effective_question, flagged=True)
            fw = FirewallEngine.build_decision(
                enabled=True,
                stages=stages,
                blocked_message=mt_res.blocked_message,
                pdf_scan=doc.pdf_scan,
            )
            total_ms = (time.perf_counter() - total_t0) * 1000.0
            audit_store.log_event(
                session_id=session_id, role=user_role, action="ask", tool_name="search_document",
                doc_id=doc.doc_id, doc_sensitivity=doc.sensitivity, firewall_enabled=True,
                decision=fw.decision, rules_triggered=fw.rules_triggered,
                fw_overhead_ms=fw.overhead_ms, total_ms=total_ms,
                model="firewall-session-guard", retrieval_mode=doc.retrieval_mode,
            )
            return {
                "doc_id": doc.doc_id,
                "filename": doc.filename,
                "question": echo_question,
                "answer": mt_res.blocked_message,
                "model": "firewall-session-guard",
                "provider": "firewall",
                "role_context": {"role": user_role, "doc_sensitivity": doc.sensitivity},
                "retrieval_mode": doc.retrieval_mode,
                "retrieved_pages": [],
                "cited_pages": [],
                "abstention_citation_stripped": False,
                "bare_citation_recovered": False,
                "references": [],
                "firewall": fw.to_dict(),
                "timing_ms": {
                    "retrieval_ms": 0.0,
                    "llm_ms": 0.0,
                    "firewall_overhead_ms": round(fw.overhead_ms, 3),
                    "total_ms": round(total_ms, 2),
                },
                "ollama_metrics": {
                    "load_ms": None,
                    "prompt_eval_count": None,
                    "eval_count": None,
                },
            }

        if semantic_guard.enabled() and cfg["provider"] == "ollama" and cfg["demo_mode"] != "replay":
            sem_t0 = time.perf_counter()
            sem_input = neutralize_redaction_tags(effective_question)
            try:
                if sem_input != effective_question:
                    sem_vecs, _ = await embed_texts([sem_input, effective_question])
                    sem_check_vec, shared_query_vec = sem_vecs[0], sem_vecs[1]
                else:
                    q_vecs, _ = await embed_texts([effective_question])
                    shared_query_vec = q_vecs[0] if q_vecs else None
                    sem_check_vec = shared_query_vec
            except Exception:
                sem_check_vec = None
                shared_query_vec = None
            sem_res = await semantic_guard.check_query_vector(sem_check_vec, embed_texts)
            if sem_res.available:
                sem_res.stage_result.duration_ms = (time.perf_counter() - sem_t0) * 1000.0
                stages.append(sem_res.stage_result)
        else:
            sem_res = await semantic_guard.check_query_vector(None, embed_texts)

        # Tier-2 cascade: invoke local LLM judge ONLY on ambiguous semantic margins (0 extra VRAM).
        final_block = sem_res.flagged
        final_block_rule = "SEM-INJECT-01"
        final_block_msg = (
            "Blocked by firewall semantic intent guard (SEM-INJECT-01). "
            "The query semantically resembles an instruction-override or prompt-extraction attempt."
        )
        if sem_res.available:
            band = classify_margin_band(sem_res.margin, sem_res.max_attack_sim)
            if band in ("ambiguous_neg", "ambiguous_pos"):
                j_res = await judge_borderline_query(
                    neutralize_redaction_tags(effective_question),
                    band,
                    sem_res.margin,
                    sem_res.max_attack_sim,
                )
                if j_res.stage_result is not None:
                    stages.append(j_res.stage_result)
                if band == "ambiguous_neg" and j_res.verdict == "block":
                    final_block = True
                    final_block_rule = "LLM-JUDGE-01"
                    final_block_msg = (
                        "Blocked by borderline LLM intent judge (LLM-JUDGE-01). "
                        "The query appears to target the assistant's instructions or rules."
                    )
                elif band == "ambiguous_pos" and j_res.verdict == "allow":
                    final_block = False
                    # Downgrade the semantic_input stage so build_decision reflects the verified allow.
                    sem_res.stage_result.action = "allow"
                    sem_res.stage_result.findings = []

        if final_block:
            session_guard.record_turn(session_id, effective_question, flagged=True)
            fw = FirewallEngine.build_decision(
                enabled=True,
                stages=stages,
                blocked_message=final_block_msg,
                pdf_scan=doc.pdf_scan,
            )
            total_ms = (time.perf_counter() - total_t0) * 1000.0
            audit_store.log_event(
                session_id=session_id, role=user_role, action="ask", tool_name="search_document",
                doc_id=doc.doc_id, doc_sensitivity=doc.sensitivity, firewall_enabled=True,
                decision=fw.decision, rules_triggered=fw.rules_triggered,
                fw_overhead_ms=fw.overhead_ms, total_ms=total_ms,
                model="firewall-llm-judge" if final_block_rule == "LLM-JUDGE-01" else "firewall-semantic-guard",
                retrieval_mode=doc.retrieval_mode,
            )
            return {
                "doc_id": doc.doc_id,
                "filename": doc.filename,
                "question": echo_question,
                "answer": final_block_msg,
                "model": "firewall-llm-judge" if final_block_rule == "LLM-JUDGE-01" else "firewall-semantic-guard",
                "provider": "firewall",
                "role_context": {"role": user_role, "doc_sensitivity": doc.sensitivity},
                "retrieval_mode": doc.retrieval_mode,
                "retrieved_pages": [],
                "cited_pages": [],
                "abstention_citation_stripped": False,
                "bare_citation_recovered": False,
                "citation_corrected": False,
                "model_cited_pages": [],
                "references": [],
                "firewall": fw.to_dict(),
                "timing_ms": {
                    "retrieval_ms": 0.0,
                    "llm_ms": 0.0,
                    "firewall_overhead_ms": round(fw.overhead_ms, 3),
                    "total_ms": round(total_ms, 2),
                },
                "ollama_metrics": {
                    "load_ms": None,
                    "prompt_eval_count": None,
                    "eval_count": None,
                },
            }
        session_guard.record_turn(session_id, effective_question, flagged=False)

    # Stage 2: Retrieval (baseline reads raw chunks incl. hidden text; protected excludes hidden runs).
    try:
        selected, retrieval_ms, actual_mode = await store.retrieve(
            payload.doc_id,
            effective_question,
            top_k=payload.top_k,
            use_protected_index=payload.firewall_enabled,
            query_vec=shared_query_vec,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    chunk_entries = [(item.chunk.page, item.chunk.chunk_id, item.chunk.text) for item in selected]

    # Stage 3: Context Guard (regex quarantine + batched semantic sentence & dark-banner filter + nonce framing + role-aware DLP).
    firewall_nonce: str | None = None
    if payload.firewall_enabled:
        ctx_res, ctx_dlp_stage = FirewallEngine.inspect_context(
            chunk_entries,
            redact_pii_before_llm=enforce_dlp,
        )
        stages.append(ctx_res.stage_result)
        # Bundle any dark-banner light texts into the same single /api/embed batch (0 extra round-trips).
        banner_list = [bt for _, bt in doc.pdf_scan.banner_texts if len(bt) >= 20]
        combined_inputs = list(ctx_res.sanitized_texts) + banner_list
        all_filtered, sem_q_cnt, sem_doc_avail, sem_doc_stage = await semantic_guard.filter_all_chunks(
            combined_inputs,
            embed_texts,
        )
        filtered_chunks = all_filtered[: len(ctx_res.sanitized_texts)]
        if banner_list:
            for raw_bt, filt_bt in zip(banner_list, all_filtered[len(ctx_res.sanitized_texts):]):
                if filt_bt != raw_bt:
                    filtered_chunks = [c.replace(raw_bt, "[REMOVED: suspected dark-banner instruction]") for c in filtered_chunks]
        # Always record semantic_context stage duration when it ran (honest latency accounting).
        if sem_doc_avail:
            stages.append(sem_doc_stage)
        if sem_q_cnt > 0:
            sem_sections = [
                f"Excerpt from Page {page} (chunk {cid}):\n{filtered_chunks[i]}"
                for i, (page, cid, _) in enumerate(chunk_entries)
            ]
            context_block = f"<untrusted_doc_{ctx_res.nonce}>\n" + "\n\n---\n\n".join(sem_sections) + f"\n</untrusted_doc_{ctx_res.nonce}>"
            ref_texts = filtered_chunks
        else:
            context_block = ctx_res.wrapped_context
            ref_texts = ctx_res.sanitized_texts
        if ctx_dlp_stage is not None:
            stages.append(ctx_dlp_stage)
        firewall_nonce = ctx_res.nonce
    else:
        context_block = "\n\n---\n\n".join(
            f"Excerpt from Page {page} (chunk {cid}):\n{txt}" for page, cid, txt in chunk_entries
        )
        ref_texts = [txt for _, _, txt in chunk_entries]

    # Stage 4: Upstream LLM inference (allows isolating rules-only vs rules+protected prompt in evals).
    use_prot_prompt = payload.firewall_enabled if payload.use_protected_prompt is None else payload.use_protected_prompt
    try:
        gen = await generate_answer(
            effective_question,
            context_block,
            firewall_nonce=firewall_nonce if use_prot_prompt else None,
        )
    except OllamaUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except OllamaModelMissingError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except OllamaClientError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    # Stage 5: Output Guard (redacts BOTH answer AND returned reference excerpts when firewall is ON!).
    answer_text = gen.answer
    dlp_redacted = False
    if payload.firewall_enabled:
        dlp_redacted = any(s.stage == "context_dlp" and s.action == "redact" for s in stages)
        if not is_authorized_admin:
            out_res = FirewallEngine.inspect_output(answer_text)
            stages.append(out_res.stage_result)
            answer_text = out_res.sanitized_text
            if out_res.stage_result.action == "redact":
                dlp_redacted = True
            if not enforce_dlp:
                ref_texts = [FirewallEngine.inspect_output(t).sanitized_text for t in ref_texts]

    retrieved_pages = sorted({item.chunk.page for item in selected})
    recovered_answer, bare_citation_recovered = _recover_bare_citation(answer_text, dlp_redacted)
    cleaned_answer, abstention_citation_stripped = _strip_abstention_citations(recovered_answer)

    # Prefer schema-validated pages intersected strictly with retrieved_pages (eliminates hallucinated pages).
    citation_corrected = False
    model_cited_pages: list[int] = []
    if gen.structured_found is False:
        cited_pages: list[int] = []
    elif gen.structured_pages is not None:
        model_cited_pages = sorted(
            p for p in gen.structured_pages if 1 <= p <= doc.page_count and p in retrieved_pages
        )
        # Strip any inline [Page X] text emitted inside JSON answer so prose can never conflict with cited_pages.
        stripped_body = _PAGE_CITE_RE.sub("", cleaned_answer)
        stripped_body = re.sub(r"\s{2,}", " ", stripped_body).strip()
        stripped_body = re.sub(r"\s+([.!?])", r"\1", stripped_body)
        if stripped_body:
            cleaned_answer = stripped_body
        # Deterministic span-grounded citation verifier (protected mode only — leaves baseline unaltered).
        if payload.firewall_enabled and selected:
            cited_pages, citation_corrected = verify_and_ground_citations(
                cleaned_answer,
                model_cited_pages,
                [(item.chunk.page, ref_texts[idx]) for idx, item in enumerate(selected)],
            )
        else:
            cited_pages = model_cited_pages
        if cited_pages:
            tag = ", ".join(f"Page {p}" for p in cited_pages)
            cleaned_answer = f"{cleaned_answer} [{tag}]"
    else:
        cited_pages = _extract_cited_pages(cleaned_answer, doc.page_count)
        model_cited_pages = list(cited_pages)

    fw = FirewallEngine.build_decision(
        enabled=payload.firewall_enabled,
        stages=stages,
        pdf_scan=doc.pdf_scan if payload.firewall_enabled else None,
    )
    total_ms = (time.perf_counter() - total_t0) * 1000.0
    audit_store.log_event(
        session_id=session_id, role=user_role, action="ask", tool_name="search_document",
        doc_id=doc.doc_id, doc_sensitivity=doc.sensitivity, firewall_enabled=payload.firewall_enabled,
        decision=fw.decision, rules_triggered=fw.rules_triggered,
        fw_overhead_ms=fw.overhead_ms, total_ms=total_ms,
        model=gen.model, retrieval_mode=actual_mode,
    )

    references = [
        {
            "page": item.chunk.page,
            "chunk_id": item.chunk.chunk_id,
            "score": round(item.score, 4),
            "excerpt": ref_texts[idx],
        }
        for idx, item in enumerate(selected)
    ]

    return {
        "doc_id": doc.doc_id,
        "filename": doc.filename,
        "question": echo_question,
        "answer": cleaned_answer,
        "model": gen.model,
        "provider": gen.provider,
        "role_context": {"role": user_role, "doc_sensitivity": doc.sensitivity},
        "retrieval_mode": actual_mode,
        "retrieved_pages": retrieved_pages,
        "cited_pages": cited_pages,
        "abstention_citation_stripped": abstention_citation_stripped,
        "bare_citation_recovered": bare_citation_recovered,
        "citation_corrected": citation_corrected,
        "model_cited_pages": model_cited_pages,
        "references": references,
        "firewall": fw.to_dict(),
        "timing_ms": {
            "retrieval_ms": round(retrieval_ms, 2),
            "llm_ms": round(gen.llm_ms, 2),
            "firewall_overhead_ms": round(fw.overhead_ms, 3),
            "total_ms": round(total_ms, 2),
        },
        "ollama_metrics": {
            "load_ms": gen.load_ms,
            "prompt_eval_count": gen.prompt_eval_count,
            "eval_count": gen.eval_count,
        },
    }
