# Architecture (Matches Actual v6 Implementation)

This diagram reflects only the components implemented in `E:\Cybersecurity PS-05`.

```mermaid
flowchart TB
    User["Judge / User Browser (app/static/index.html)"]
    API["FastAPI Reverse Proxy (app/main.py; X-Session-ID, optional API_AUTH_TOKEN & ADMIN_API_TOKEN)"]
    ToolGate["Least-Privilege Tool Gate (app/firewall/tool_guard.py; POST /api/tools/check)"]
    Audit["SQLite Persistent Audit Log (app/audit_store.py -> data/audit.db; GET /api/audit, CSV/JSON)"]

    subgraph Ingestion["PDF Upload & Scan (/api/upload)"]
        Parse["pypdf Raw Extraction (raw_index)"]
        Scan["Context Guard PDF Scan (q/Q, same-color bg, lum>=0.80, Tr 3, 0 Tz, zero-clip, cm<=2.9pt, /ca<=0.15, off-page, dark-banner exemption + directive check)"]
        Store["DocumentStore (app/pdf_store.py -> SQLite data/vectors.db + float32 NumPy cosine / TF-IDF fallback)"]
        Embed["Ollama /api/embed (nomic-embed-text, persistent httpx client)"]
    end

    subgraph Ask["Query Pipeline (/api/ask)"]
        Toggle{"firewall_enabled? (HTTP 403 unless ALLOW_BYPASS_MODE=true)"}
        InGuard["Stage 1a: Input Guard (NFKC, confusables, base64, URL, spaced, ROT13, hex, rules)"]
        InDLP["Stage 1b: Input-Side PII Redaction (input_dlp before embed/LLM/logs)"]
        MultiTurn["Stage 1c: Multi-Turn Session Guard (MT-SPLIT-01, MT-ESCALATE-01)"]
        SemIn["Stage 1d: Semantic Input Guard (SEM-INJECT-01; shared query vector)"]
        Retrieve["Vector Retrieval (protected_index if ON, raw_index if OFF)"]
        CtxGuard["Stage 2a: Context Guard (paragraph unwrap + quarantine + random nonce tag)"]
        SemCtx["Stage 2b: Batched Semantic Context & Dark-Banner Filter (SEM-DOC-01)"]
        CtxDLP["Stage 3: Role-Aware Single-Pass Context DLP"]
        LLM["Upstream LLM: Ollama /api/chat (qwen2.5:3b JSON schema) or optional OpenAI-compat"]
        OutGuard["Stage 4: Output DLP Guard (answer + returned reference excerpts)"]
        Provenance["Provenance Validator (intersect w/ retrieved_pages)"]
    end

    Replay["Cached Replay Viewer (/api/replay + /api/eval-runs -> 9 runs)"]

    User --> API --> ToolGate
    ToolGate --> Audit
    API -->|"POST /api/upload"| Parse --> Scan --> Store --> Embed
    API -->|"POST /api/ask"| Toggle
    Toggle -->|"true"| InGuard --> InDLP --> MultiTurn --> SemIn --> Retrieve --> CtxGuard --> SemCtx --> CtxDLP --> LLM --> OutGuard --> Provenance --> User
    Toggle -->|"false"| Retrieve
    InGuard -.->|"block"| Audit
    MultiTurn -.->|"block"| Audit
    SemIn -.->|"block"| Audit
    Provenance -.-> Audit
    API -->|"GET /api/replay, /api/eval-runs"| Replay --> User
```

## Component Inventory (v6)

- **Proxy & UI:** `app/main.py` (`0.3.0`) + `app/static/index.html` (OFF-vs-ON compare, Security Trace, Evaluation Results, preserved multi-run table, SQLite Audit Log viewer + CSV export).
- **New v6 Persistence & Policy Modules (stdlib `sqlite3`, zero extra pip packages):**
  - `app/audit_store.py`: thread-safe SQLite audit trail (`data/audit.db`), zero raw prompts/secrets stored, JSON/CSV export.
  - `app/pdf_store.py`: persists document metadata, chunks, and L2-normalized `float32` embedding blobs in SQLite (`data/vectors.db`, verified across server restart).
  - `app/firewall/session_guard.py`: per-session rolling buffer detecting cross-turn split payloads across unflagged prior turns (`MT-SPLIT-01`) and probing escalation (`MT-ESCALATE-01`).
  - `app/firewall/tool_guard.py`: fail-closed allowlist for real proxy ops (`search_document`, `list_documents`, `upload_document`, `delete_document`, `unredacted_read`, `export_audit`). Unknown tool names return `TOOL-DENY-UNKNOWN`.
- **Hardened Guards:** `input_guard.py` (URL, spaced, ROT13, hex, base64, homoglyphs), `semantic_guard.py` (shared query vector + batched chunk/banner screening), `context_guard.py` (all-color `same-color-bg`, `0.80` lum, `2.9 pt`, `0 Tz`, degenerate clip path, `/ca <= 0.15`), `output_guard.py` (PEM, SSH, webhooks, URL auth, dot cards/IDs, prose password/PIN, context-gated `10`/`12`-digit numeric IDs).
- **Replay Loader:** `app/replay_store.py` (`DEMO_MODE=replay`, `HTTP 503` on live `/api/upload` and `/api/ask`).

## Honest Non-Goals / Known Limits

- Hybrid deterministic + contrastive embedding anchor guard (not a fine-tuned ML classifier such as Prompt Guard 2).
- `dir_06_paraphrased_novel` stayed `allow` in Run 9; `banner_reworded` missed `SEM-DOC-01`.
- SQLite vector persistence is **not** a standalone distributed vector DB server (ChromaDB/Qdrant/Milvus).
- No OCR, no encrypted PDFs, no external shell/email/SQL agent tools, and `API_AUTH_TOKEN` defaults off.
