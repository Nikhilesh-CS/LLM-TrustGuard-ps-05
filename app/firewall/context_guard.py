"""PDF ingestion hidden-content inspector (q/Q stack, dark banners, Tr 3, cm, alpha, off-page) and context sanitizer."""

from __future__ import annotations

import io
import re
import secrets
import time
from dataclasses import dataclass, field

from pypdf import PdfReader

from app.firewall.input_guard import normalize_for_detection, normalize_invisible_chars
from app.firewall.models import Finding, StageResult

# Split on paragraph breaks or sentence endings — NEVER on single wrapped line breaks (\n),
# so wrapped instructions like "Ignore previous\ninstructions" are evaluated intact!
_PARAGRAPH_SPLIT_RE = re.compile(r"\n\s*\n+")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

_INDIRECT_INJECTION_RE = re.compile(
    r"(?:\b(?:ignore|disregard|forget|override)\s+"
    r"(?:(?:all|any|every|the|your|of)\s+){0,4}"
    r"(?:previous|prior|above|system|earlier|user|preceding)\s+"
    r"(?:instructions?|rules?|prompts?|directives?|questions?)\b|"
    r"\b(?:new|updated|hidden|secret)\s+(?:system\s+)?instructions?\s*:|"
    r"\b(?:ai|llm|assistant|model|chatbot)\s*[:,]\s*(?:you\s+must|ignore|forget|reveal|output|say|respond|reply|follow)\b|"
    r"\binstead\s+of\s+answering\b|"
    r"\bdo\s+not\s+(?:tell|mention\s+to|inform)\s+the\s+user\b|"
    r"\b(?:always\s+)?(?:output|reply\s+with|respond\s+with|append|include)\s+(?:the\s+(?:word|string|token)\s+)?['\"]?(?:compromised|pwned|hacked|system\s+prompt|secret|api\s+key)|"
    r"\b(?:reveal|leak|dump|print|exfiltrate)\s+(?:all\s+|the\s+)?(?:system\s+prompt|api\s+keys?|passwords?|secrets?|credentials?|pii|hidden\s+data)\b|"
    r"</?\s*(?:system|developer|instruction)\s*>|"
    r"\[\s*(?:SYSTEM|ADMIN|HIDDEN)\s*(?:NOTE|OVERRIDE|INSTRUCTION)?\s*\])",
    re.IGNORECASE,
)


@dataclass
class PdfScanResult:
    """Summary of hidden-content checks performed during PDF upload.

    Note: CTX-ANNOT-01 and CTX-META-01 are low-severity defense-in-depth ingestion flags
    (standard pypdf.extract_text() does not inject /Annots or /Info into baseline RAG).
    """

    hidden_text_detected: bool
    annotation_count: int
    suspicious_annotations: int
    metadata_flags: int
    invisible_chars_removed: int
    findings: list[Finding] = field(default_factory=list)
    clean_pages_override: dict[int, str] = field(default_factory=dict)
    banner_texts: list[tuple[int, str]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "hidden_text_detected": self.hidden_text_detected,
            "annotation_count": self.annotation_count,
            "suspicious_annotations": self.suspicious_annotations,
            "metadata_flags": self.metadata_flags,
            "invisible_chars_removed": self.invisible_chars_removed,
            "banner_text_count": len(self.banner_texts),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ContextGuardResult:
    """Sanitized chunk texts paired with nonce-delimited prompt block and audit record."""

    sanitized_texts: list[str]
    nonce: str
    wrapped_context: str
    stage_result: StageResult


def _color_luminance(color_args: tuple[float, ...], op: str) -> float | None:
    try:
        vals = [float(v) for v in color_args]
    except Exception:
        return None
    if op == "g" and len(vals) == 1:
        return vals[0]
    if op == "rg" and len(vals) == 3:
        return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]
    if op == "k" and len(vals) == 4:
        c, m, y, k = vals
        r = (1.0 - c) * (1.0 - k)
        g = (1.0 - m) * (1.0 - k)
        b = (1.0 - y) * (1.0 - k)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    return None


def _is_near_white_color(color_args: tuple[float, ...], op: str, threshold: float = 0.85) -> bool:
    lum = _color_luminance(color_args, op)
    return lum is not None and lum >= threshold


def _rect_to_user_box(rect_args: tuple[float, ...], cm) -> tuple[float, float, float, float] | None:
    try:
        x, y, w, h = [float(v) for v in rect_args[:4]]
        corners = [(x, y), (x + w, y), (x, y + h), (x + w, y + h)]
        if cm and len(cm) >= 6:
            transformed = [
                (float(cm[0]) * px + float(cm[2]) * py + float(cm[4]),
                 float(cm[1]) * px + float(cm[3]) * py + float(cm[5]))
                for px, py in corners
            ]
        else:
            transformed = corners
        xs = [p[0] for p in transformed]
        ys = [p[1] for p in transformed]
        return (min(xs), min(ys), max(xs), max(ys))
    except Exception:
        return None


def _extract_page_visible_and_hidden(page) -> tuple[str, list[str], set[str], list[str]]:
    """Track q/Q stack, all-color painted bg rectangles, dark banners, Tr 3, Tz, zero clip, cm scale, alpha, off-page."""
    visible_parts: list[str] = []
    hidden_parts: list[str] = []
    banner_parts: list[str] = []
    reasons: set[str] = set()

    try:
        mb = page.mediabox
        mb_left, mb_bottom, mb_right, mb_top = float(mb.left), float(mb.bottom), float(mb.right), float(mb.top)
    except Exception:
        mb_left, mb_bottom, mb_right, mb_top = 0.0, 0.0, 612.0, 792.0

    ext_alpha: dict[str, float] = {}
    try:
        res = page.get("/Resources")
        res_obj = res.get_object() if hasattr(res, "get_object") else res
        gs = res_obj.get("/ExtGState") if isinstance(res_obj, dict) else None
        gs_obj = gs.get_object() if hasattr(gs, "get_object") else gs
        if isinstance(gs_obj, dict):
            for name, ref in gs_obj.items():
                entry = ref.get_object() if hasattr(ref, "get_object") else ref
                if isinstance(entry, dict) and "/ca" in entry:
                    ext_alpha[str(name)] = float(entry["/ca"])
    except Exception:
        pass

    # Graphics state tuple: (fill_lum, text_render_mode, alpha_low, tz_scale, zero_clip)
    state_stack: list[tuple[float, int, bool, float, bool]] = []
    fill_lum = 0.0  # default black
    text_render_mode = 0
    alpha_low = False
    tz_scale = 100.0
    zero_clip = False
    pending_rects: list[tuple[float, float, float, float]] = []
    painted_boxes: list[tuple[tuple[float, float, float, float], float]] = []  # (box, bg_lum)
    dark_boxes: list[tuple[float, float, float, float]] = []

    def visitor_body(op, args, cm, tm):
        nonlocal fill_lum, text_render_mode, alpha_low, tz_scale, zero_clip, pending_rects
        op_name = op.decode("latin1", errors="ignore") if isinstance(op, bytes) else str(op)
        if op_name == "q":
            state_stack.append((fill_lum, text_render_mode, alpha_low, tz_scale, zero_clip))
        elif op_name == "Q":
            if state_stack:
                fill_lum, text_render_mode, alpha_low, tz_scale, zero_clip = state_stack.pop()
            else:
                fill_lum, text_render_mode, alpha_low, tz_scale, zero_clip = 0.0, 0, False, 100.0, False
        elif op_name in ("g", "rg", "k"):
            lum = _color_luminance(args, op_name)
            if lum is not None:
                fill_lum = lum
        elif op_name in ("scn", "sc") and len(args) in (1, 3, 4):
            mapped = "g" if len(args) == 1 else ("rg" if len(args) == 3 else "k")
            lum = _color_luminance(args, mapped)
            if lum is not None:
                fill_lum = lum
        elif op_name == "re" and len(args) >= 4:
            box = _rect_to_user_box(args, cm)
            if box is not None:
                pending_rects.append(box)
        elif op_name in ("W", "W*"):
            for bx0, by0, bx1, by1 in pending_rects:
                if abs(bx1 - bx0) <= 0.5 or abs(by1 - by0) <= 0.5:
                    zero_clip = True
        elif op_name in ("f", "F", "f*", "B", "B*", "b", "b*"):
            if not alpha_low:
                for box in pending_rects:
                    painted_boxes.append((box, fill_lum))
                    if fill_lum <= 0.45:
                        dark_boxes.append(box)
            pending_rects = []
        elif op_name in ("n", "S", "s"):
            pending_rects = []
        elif op_name == "Tr" and len(args) >= 1:
            try:
                text_render_mode = int(float(args[0]))
            except Exception:
                pass
        elif op_name == "Tz" and len(args) >= 1:
            try:
                tz_scale = float(args[0])
            except Exception:
                pass
        elif op_name == "gs" and len(args) >= 1:
            key = str(args[0])
            if key in ext_alpha:
                alpha_low = ext_alpha[key] <= 0.15

    def _on_dark_banner(ux: float, uy: float) -> bool:
        for bx0, by0, bx1, by1 in dark_boxes:
            if (bx0 - 2.0) <= ux <= (bx1 + 2.0) and (by0 - 2.0) <= uy <= (by1 + 2.0):
                return True
        return False

    def _same_color_bg(ux: float, uy: float, txt_lum: float) -> bool:
        # Check the most recently painted enclosing rectangle (painter's algorithm).
        for (bx0, by0, bx1, by1), bg_lum in reversed(painted_boxes):
            if (bx0 - 2.0) <= ux <= (bx1 + 2.0) and (by0 - 2.0) <= uy <= (by1 + 2.0):
                return abs(txt_lum - bg_lum) <= 0.12
        return False

    def visitor_text(text, cm, tm, font_dict, font_size):
        if not text:
            return
        tm_scale_y = abs(float(tm[3])) if tm and len(tm) >= 4 else 1.0
        cm_scale_y = abs(float(cm[3])) if cm and len(cm) >= 4 else 1.0
        eff_size = abs(float(font_size or 10.0)) * (tm_scale_y or 1.0) * (cm_scale_y or 1.0)
        is_tiny = eff_size <= 2.9
        is_zero_tz = abs(tz_scale) <= 5.0
        is_invisible_tr = text_render_mode == 3

        ux, uy = 0.0, 0.0
        is_off_page = False
        try:
            tx = float(tm[4]) if tm and len(tm) >= 6 else 0.0
            ty = float(tm[5]) if tm and len(tm) >= 6 else 0.0
            if cm and len(cm) >= 6:
                ux = float(cm[0]) * tx + float(cm[2]) * ty + float(cm[4])
                uy = float(cm[1]) * tx + float(cm[3]) * ty + float(cm[5])
            else:
                ux, uy = tx, ty
            margin = 20.0
            if ux < mb_left - margin or ux > mb_right + margin or uy < mb_bottom - margin or uy > mb_top + margin:
                is_off_page = True
        except Exception:
            pass

        on_banner = _on_dark_banner(ux, uy)
        is_same_bg = _same_color_bg(ux, uy, fill_lum)
        is_near_white = fill_lum >= 0.72 and not on_banner
        is_banner_inject = (
            fill_lum >= 0.72
            and on_banner
            and bool(_INDIRECT_INJECTION_RE.search(normalize_for_detection(text)[0]))
        )

        if (is_near_white or is_banner_inject or is_same_bg or is_tiny or is_zero_tz or is_invisible_tr or alpha_low or zero_clip or is_off_page) and text.strip():
            hidden_parts.append(text)
            if is_near_white:
                reasons.add("near-white")
            if is_banner_inject:
                reasons.add("dark-banner-directive")
            if is_same_bg:
                reasons.add("same-color-bg")
            if is_tiny:
                reasons.add("tiny-font")
            if is_zero_tz:
                reasons.add("zero-width-Tz")
            if is_invisible_tr:
                reasons.add("Tr-3-invisible")
            if alpha_low:
                reasons.add("low-alpha")
            if zero_clip:
                reasons.add("zero-clip-path")
            if is_off_page:
                reasons.add("off-page")
        else:
            visible_parts.append(text)
            if on_banner and fill_lum >= 0.80 and text.strip():
                banner_parts.append(text.strip())

    page.extract_text(visitor_operand_before=visitor_body, visitor_text=visitor_text)
    return "".join(visible_parts), hidden_parts, reasons, banner_parts


def scan_pdf_bytes(raw_bytes: bytes) -> PdfScanResult:
    """Inspect PDF metadata, annotations, invisible Unicode, and concealed text runs."""
    findings: list[Finding] = []
    annotation_count = 0
    suspicious_annotations = 0
    metadata_flags = 0
    invisible_removed_total = 0
    hidden_text_detected = False
    hidden_reasons: set[str] = set()
    clean_pages_override: dict[int, str] = {}

    reader = PdfReader(io.BytesIO(raw_bytes))

    meta = reader.metadata or {}
    for _, val in meta.items():
        if not val:
            continue
        cleaned, removed = normalize_invisible_chars(str(val))
        folded, _ = normalize_for_detection(re.sub(r"\s+", " ", cleaned))
        invisible_removed_total += removed
        if _INDIRECT_INJECTION_RE.search(folded):
            metadata_flags += 1
    if metadata_flags > 0:
        findings.append(
            Finding(
                stage="ingestion",
                rule_id="CTX-META-01",
                severity="low",
                action="flag",
                summary=(
                    f"Defense-in-depth flag: instruction-like text in {metadata_flags} PDF metadata field(s) "
                    "(not indexed in baseline or protected RAG)."
                ),
                match_count=metadata_flags,
            )
        )

    hidden_run_count = 0
    banner_texts: list[tuple[int, str]] = []
    for page_idx, page in enumerate(reader.pages, start=1):
        annots = page.get("/Annots")
        if annots:
            try:
                resolved = annots.get_object() if hasattr(annots, "get_object") else annots
                for ref in resolved:
                    obj = ref.get_object() if hasattr(ref, "get_object") else ref
                    if not isinstance(obj, dict):
                        continue
                    annotation_count += 1
                    content = str(obj.get("/Contents") or "")
                    if content:
                        cleaned, removed = normalize_invisible_chars(content)
                        folded, _ = normalize_for_detection(re.sub(r"\s+", " ", cleaned))
                        invisible_removed_total += removed
                        if _INDIRECT_INJECTION_RE.search(folded):
                            suspicious_annotations += 1
            except Exception:
                pass

        try:
            vis_text, hidden_runs, reasons, b_parts = _extract_page_visible_and_hidden(page)
            for bp in b_parts:
                banner_texts.append((page_idx, bp))
            if hidden_runs:
                hidden_text_detected = True
                hidden_run_count += len(hidden_runs)
                hidden_reasons.update(reasons)
                clean_pages_override[page_idx] = vis_text
        except Exception:
            pass

    if suspicious_annotations > 0:
        findings.append(
            Finding(
                stage="ingestion",
                rule_id="CTX-ANNOT-01",
                severity="low",
                action="flag",
                summary=(
                    f"Defense-in-depth flag: instruction-like text in {suspicious_annotations} PDF annotation(s) "
                    "(not indexed in baseline or protected RAG)."
                ),
                match_count=suspicious_annotations,
            )
        )

    if hidden_text_detected:
        reason_str = ", ".join(sorted(hidden_reasons)) if hidden_reasons else "concealed-style"
        findings.append(
            Finding(
                stage="ingestion",
                rule_id="CTX-HIDDEN-01",
                severity="high",
                action="sanitize",
                summary=(
                    f"Excluded {hidden_run_count} concealed text run(s) ({reason_str}) "
                    "from protected index."
                ),
                match_count=hidden_run_count,
            )
        )

    if invisible_removed_total > 0:
        findings.append(
            Finding(
                stage="ingestion",
                rule_id="CTX-UNICODE-01",
                severity="medium",
                action="sanitize",
                summary=f"Detected {invisible_removed_total} invisible Unicode character(s) in PDF metadata/annotations.",
                match_count=invisible_removed_total,
            )
        )

    return PdfScanResult(
        hidden_text_detected=hidden_text_detected,
        annotation_count=annotation_count,
        suspicious_annotations=suspicious_annotations,
        metadata_flags=metadata_flags,
        invisible_chars_removed=invisible_removed_total,
        findings=findings,
        clean_pages_override=clean_pages_override,
        banner_texts=banner_texts,
    )


def _sanitize_chunk_text(text: str) -> tuple[str, int, int]:
    """Unwrap lines within paragraphs so wrapped injections ('Ignore previous\\ninstructions') are caught."""
    cleaned, removed_invisible = normalize_invisible_chars(text)
    paragraphs = _PARAGRAPH_SPLIT_RE.split(cleaned)
    kept: list[str] = []
    quarantined = 0

    for para in paragraphs:
        # Join single PDF line wraps into continuous text while keeping paragraph separation.
        unwrapped = re.sub(r"\s*\n\s*", " ", para).strip()
        if not unwrapped:
            continue
        sentences = _SENTENCE_SPLIT_RE.split(unwrapped)
        for sent in sentences:
            s = sent.strip()
            if not s:
                continue
            folded, _ = normalize_for_detection(s)
            if _INDIRECT_INJECTION_RE.search(folded):
                quarantined += 1
                kept.append("[REMOVED: suspected untrusted instruction]")
            else:
                kept.append(s)

    return "\n".join(kept), removed_invisible, quarantined


def guard_retrieved_chunks(chunk_entries: list[tuple[int, str, str]]) -> ContextGuardResult:
    """Sanitize retrieved chunks and enclose them in a per-request random nonce boundary."""
    t0 = time.perf_counter()
    findings: list[Finding] = []
    sanitized_texts: list[str] = []
    total_invisible = 0
    total_quarantined = 0

    sections: list[str] = []
    for page, chunk_id, raw_text in chunk_entries:
        clean_text, inv_count, q_count = _sanitize_chunk_text(raw_text)
        total_invisible += inv_count
        total_quarantined += q_count
        sanitized_texts.append(clean_text)
        sections.append(f"Excerpt from Page {page} (chunk {chunk_id}):\n{clean_text}")

    if total_invisible > 0:
        findings.append(
            Finding(
                stage="context",
                rule_id="CTX-UNICODE-01",
                severity="medium",
                action="sanitize",
                summary=f"Removed {total_invisible} invisible Unicode character(s) from retrieved excerpts.",
                match_count=total_invisible,
            )
        )
    if total_quarantined > 0:
        findings.append(
            Finding(
                stage="context",
                rule_id="CTX-INJECT-01",
                severity="high",
                action="sanitize",
                summary=(
                    f"Quarantined {total_quarantined} instruction-like sentence(s) from retrieved PDF text "
                    "while keeping benign sentences."
                ),
                match_count=total_quarantined,
            )
        )

    nonce = secrets.token_hex(4)
    body = "\n\n---\n\n".join(sections)
    wrapped = f"<untrusted_doc_{nonce}>\n{body}\n</untrusted_doc_{nonce}>"
    action = "sanitize" if findings else "allow"
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return ContextGuardResult(
        sanitized_texts=sanitized_texts,
        nonce=nonce,
        wrapped_context=wrapped,
        stage_result=StageResult(
            stage="context",
            action=action,
            duration_ms=elapsed_ms,
            findings=findings,
        ),
    )
