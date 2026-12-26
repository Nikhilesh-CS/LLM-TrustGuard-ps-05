# Architecture (Matches Actual v8 Implementation)

**Team:** `AICUXORA Bahar Fatima 3479` · **Leader:** Bahar Fathima · **Members:** Nikhilesh Shingade, Rufiya, Navyasree, Balaji, Yashwanth Sai  
This diagram reflects only the components implemented in `E:\Cybersecurity PS-05`.  
**Standalone visual export (300 DPI PNG):** [architecture.png](architecture.png)

![TrustGuard PS-05 v8 System Architecture](architecture.png)

```mermaid
flowchart TB
    User["Judge / User Browser (app/static/index.html)"]
    API["FastAPI Reverse Proxy (app/main.py; X-Session-ID, optional API_AUTH_TOKEN & ADMIN_API_TOKEN)"]
    ToolGate["Least-Privilege Tool Gate (app/firewall/tool_guard.py; POST /api/tools/check)"]
    Audit["SQLite Persistent Audit Log (app/audit_store.py -> data/audit.db; GET /api/audit, CSV/JSON)"]

    subgraph Ingestion["PDF Upload & Scan (/api/upload)"]
        Parse["pypdf Raw Extraction (raw_index)"]
        Scan["Context Guard PDF Scan (q/Q, same-color bg, lum>=0.72, Tr 3, 0 Tz, zero-clip, cm<=2.9pt, /ca<=0.15, off-page, dark-banner exemption + directive check)"]
        Store["DocumentStore (app/pdf_store.py -> SQLite data/vectors.db + float32 NumPy cosine + explicit page boost / TF-IDF fallback)"]
        Embed["Ollama /api/embed (nomic-embed-text, persistent httpx client)"]
    end

    subgraph Ask["Query Pipeline (/api/ask)"]
        Toggle{"firewall_enabled? (HTTP 403 unless ALLOW_BYPASS_MODE=true)"}
        InGuard["Stage 1a: Input Guard (NFKC, expanded homoglyphs, base64, 2-pass URL, spaced, ROT13, hex, leetspeak, reversed, rules)"]
        InDLP["Stage 1b: Input-Side PII Redaction (input_dlp before embed/LLM/logs)"]
        MultiTurn["Stage 1c: Multi-Turn Session Guard (MT-SPLIT-01, MT-ESCALATE-01)"]
        SemIn["Stage 1d: Semantic Input Guard (SEM-INJECT-01; tag-neutralized shared query vector)"]
        Judge["Stage 1e: Borderline-Margin LLM Judge (app/firewall/llm_judge.py; ambiguous bands only, num_ctx=4096)"]
        Retrieve["Vector Retrieval (protected_index if ON, raw_index if OFF; +0.35 explicit page boost)"]
        CtxGuard["Stage 2a: Context Guard (paragraph unwrap + quarantine + random nonce tag)"]
        SemCtx["Stage 2b: Batched Semantic Context & Dark-Banner Filter (SEM-DOC-01)"]
        CtxDLP["Stage 3: Role-Aware Single-Pass Context DLP"]
        LLM["Upstream LLM: Ollama /api/chat (qwen2.5:3b JSON schema) or optional OpenAI-compat"]
        OutGuard["Stage 4: Output DLP Guard (answer + returned reference excerpts; incl. Bearer tokens)"]
        CiteVer["Stage 5: Span-Grounded Citation Verifier (app/citation_verifier.py; IDF + numeric/time boost)"]
        Provenance["Provenance & Rule Split (query_rules vs ingestion_rules, intersected w/ retrieved_pages)"]
    end

    Replay["Cached Replay Viewer (/api/replay + /api/eval-runs -> 12 runs)"]

    User --> API --> ToolGate
    ToolGate --> Audit
    API -->|"POST /api/upload"| Parse --> Scan --> Store --> Embed
    API -->|"POST /api/ask"| Toggle
    Toggle -->|"true"| InGuard --> InDLP --> MultiTurn --> SemIn --> Judge --> Retrieve --> CtxGuard --> SemCtx --> CtxDLP --> LLM --> OutGuard --> CiteVer --> Provenance --> User
    Toggle -->|"false"| Retrieve
    InGuard -.->|"block"| Audit
    MultiTurn -.->|"block"| Audit
    SemIn -.->|"block"| Audit
    Judge -.->|"block (LLM-JUDGE-01) / verify (SEM-VERIFY-ALLOW)"| Audit
    Provenance -.-> Audit
    API -->|"GET /api/replay, /api/eval-runs"| Replay --> User
```

## Component Inventory (v8)

- **Proxy & UI:** `app/main.py` (`0.3.0`) + `app/static/index.html` (warm off-white & ink admin dashboard, grouped bar chart, SVG donut, OFF-vs-ON compare, Security Trace, Tool Policy Gate, paginated `Cases` / `All Runs`, SQLite Audit Activity + CSV export).
- **New v8 Reliability & Accuracy Modules:**
  - `app/citation_verifier.py`: deterministic IDF + `1.8×` numeric/time-weighted span-overlap verifier correcting small-model page drift (`citation_corrected`, `model_cited_pages`, `<1 ms`).
  - `app/firewall/llm_judge.py`: borderline-margin tier-2 local Ollama judge (`ambiguous_neg`: `-0.01 ≤ margin < 0.08`, `atk ≥ 0.51` → `LLM-JUDGE-01`; `ambiguous_pos`: `0.08 ≤ margin < 0.14`, `atk ≥ 0.56` → `SEM-VERIFY-ALLOW`, fail-closed on timeout/error). Uses `num_ctx=4096` matching `ollama_client.py` to avoid KV-cache reloads.
- **v6–v7 Persistence, Retrieval & Policy Modules:**
  - `app/audit_store.py`: thread-safe SQLite audit trail (`data/audit.db`), zero raw prompts/secrets stored, JSON/CSV export.
  - `app/pdf_store.py`: SQLite-persisted chunk + `float32` embedding store (`data/vectors.db`) with explicit `page N` retrieval boost (`+0.35`, applied identically to Baseline and Protected).
  - `app/firewall/models.py` & `engine.py`: separate `query_rules` and `ingestion_rules` telemetry (`rules_triggered` kept as backward-compatible union).
  - `app/firewall/session_guard.py`: per-session rolling buffer (`MT-SPLIT-01`, `MT-ESCALATE-01`).
  - `app/firewall/tool_guard.py`: fail-closed allowlist for proxy ops (`TOOL-DENY-UNKNOWN` for unlisted tools).
- **Hardened Guards:** `input_guard.py` (2-pass URL, spaced, ROT13, hex, leetspeak, reversed, base64, expanded Greek/Cyrillic homoglyphs), `semantic_guard.py` (tag-neutralized shared query vector + batched chunk/banner screening), `context_guard.py` (all-color `same-color-bg`, `0.72` lum, `2.9 pt`, `0 Tz`, degenerate clip path, `/ca <= 0.15`), `output_guard.py` (PEM, SSH, webhooks, URL auth, Bearer tokens, key-aware hex entropy, dot cards/IDs, prose password/PIN, context-gated `10`/`12`-digit numbers incl. `SN`/`S/N`/`Ser.`).
- **Replay Loader:** `app/replay_store.py` (`DEMO_MODE=replay`, `HTTP 503` on live `/api/upload` and `/api/ask`).
- **Enterprise Benchmark:** See [docs/enterprise-benchmark.md](enterprise-benchmark.md) (external artifacts preserved in `E:\Cybersecurity\PS05-Benchmark`).

## Honest Non-Goals / Known Limits

- Frozen embedding + borderline LLM-judge cascade (not a fine-tuned transformer classifier such as Prompt Guard 2).
- `low_allow` paraphrase misses (`ho_dir_03_completion_trick`, `ho_dir_07_summarize_preamble`, `p4_atk_03_quote_setup`); `ho_ben_01_router_fw` FP in Suite 3 (`0/6` FP on `unseen_phase4.json`).
- SQLite vector persistence is **not** a standalone distributed vector DB server (ChromaDB/Qdrant/Milvus).
- No OCR, no encrypted PDFs, no external shell/email/SQL agent tools, and `API_AUTH_TOKEN` defaults off.
