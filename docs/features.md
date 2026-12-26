# Feature List & Official PS-05 Requirement Mapping

**Project:** TrustGuard PS-05 (`v8`, `0.3.0`)  
**Team:** `AICUXORA Bahar Fatima 3479`  
**Team Leader:** Bahar Fathima  
**Team Members:** Nikhilesh Shingade, Rufiya, Navyasree, Balaji, Yashwanth Sai  
**Problem Statement:** AICUXORA 2027 — Cybersecurity `PS-05`  

Every item below is labeled honestly as **Implemented**, **Partial**, or **Planned / Not Implemented**.

---

## 1. Alignment to Official PS-05 *Key Technical Additions*

| Official Requirement | Status | Actual Implementation (`E:\Cybersecurity PS-05`) | Honest Caveat / Gap |
| --- | --- | --- | --- |
| **Direct & indirect prompt injection detection across retrieved RAG documents** | **Implemented** | `app/firewall/input_guard.py`, `context_guard.py`, `semantic_guard.py`, `llm_judge.py`. Dual PDF index (`raw_index` vs `protected_index`), `q`/`Q` graphics-state stack, `same-color-bg`, `lum>=0.72`, `Tr 3`, `0 Tz`, degenerate clip, `cm<=2.9pt`, `/ca<=0.15`, off-page scan, dark-banner directive check, paragraph-unwrap quarantine, random `<untrusted_doc_{nonce}>` tags. | `banner_reworded`, nested Form XObjects, and 3 `low_allow` paraphrases (`ho_dir_03`, `ho_dir_07`, `p4_atk_03`) remain open. |
| **Multi-turn jailbreak tracking & encoded / multilingual / code-mixed attack resilience** | **Implemented** | `app/firewall/session_guard.py` (`MT-SPLIT-01`, `MT-ESCALATE-01`); NFKC + expanded Greek/Cyrillic homoglyphs, Base64 (`>=28` chars), 2-pass URL decode, space-collapse, ROT13, hex blobs, leetspeak, reversed text; multilingual semantic anchors (`8/8` Run 12 encoded/ml/cm blocked). | Bounded rolling turn window; does not model arbitrary multi-branch attack trees or unanchored low-resource slang. |
| **Real-time PII, secret-key, and confidential-data redaction on inputs & outputs** | **Implemented** | `input_dlp` (before embedding/LLM/history/echo) + `output_guard.py` on **both** answers and returned API `references`: PEM, OpenSSH, Slack/Discord webhooks, URL basic-auth, Bearer/JWT, API-key prefixes, key-aware hex/entropy KV, Luhn cards, SSN, PAN, Passport, standard + obfuscated emails, context-gated 10-digit Indian mobile & 12-digit IDs, badge IDs (Invoice/ISBN/IMEI/`SN` exempted). | Role-aware regex/Luhn/entropy (not Microsoft Presidio NER); `pii_04` shifted `redact → block` on `qwen2.5:3b`. |
| **Strict least-privilege policy engine for LLM function / tool-call validation** | **Implemented** *(proxy ops)* | `app/firewall/tool_guard.py` fail-closed allowlist for `search_document`, `list_documents`, `upload_document`, `delete_document`, `unredacted_read`, `export_audit`; exposed via `POST /api/tools/check` (`TOOL-DENY-UNKNOWN` for unlisted tools such as `shell_exec`, `send_email`). | Gates proxy operations only — no external shell/email/SQL agent tools are attached to the LLM. |
| **Dual-stage fast heuristic + lightweight semantic classifier for low-latency filtering** | **Implemented** *(embedding + judge cascade)* | Fast deterministic stage (`<1 ms`) → shared-vector `nomic-embed-text` contrastive cosine guard (`SEM-INJECT-01`, `SEM-DOC-01`) → borderline-margin-only local LLM judge (`LLM-JUDGE-01` / `SEM-VERIFY-ALLOW`, `num_ctx=4096`, JSON schema verdict). | Uses frozen `nomic-embed-text` + borderline LLM judge instead of a fine-tuned DeBERTa / Prompt Guard 2 classifier (`4 GiB` VRAM constraint). |
| **Automated red-team evaluation harness & audit logging dashboard** | **Implemented** | `eval/run_eval.py` (3-way ablation, `ref_leak` + `effective_asr`, strict `all()` + exact citation scoring, `n=30` latency), `eval/heldout_v7.json`, `12` preserved JSON runs; `app/audit_store.py` (`data/audit.db`, zero raw prompts/secrets) + `/api/audit/export?fmt=csv\|json`; warm off-white & ink dashboard (`app/static/index.html`). | Small synthetic suites (`n=26`/`n=23`/`n=14`) carry wide Wilson CIs; not proof of general security. |

---

## 2. Core Platform & Security Monitoring Features

- **Reverse Proxy Gateway (`app/main.py`, `0.3.0`):** Single-entry FastAPI server supporting `firewall_enabled: true | false` side-by-side comparisons (server-locked behind `ALLOW_BYPASS_MODE=false` → `HTTP 403` by default).
- **Data Protection & Role-Aware Access:** `X-Session-ID` document isolation; optional `API_AUTH_TOKEN` Bearer gate; optional server-side `ADMIN_API_TOKEN` for unredacted view of `sensitivity="restricted"` documents only.
- **Persistent Storage (`sqlite3`):** `data/vectors.db` (chunks + L2-normalized `float32` embeddings + TF-IDF fallback + explicit `page N` `+0.35` retrieval boost) and `data/audit.db` (zero raw prompts/secrets).
- **Span-Grounded Citation Verifier (`app/citation_verifier.py`):** Deterministic IDF + `1.8×` numeric/time-weighted overlap check eliminating small-model page drift (`82.4% → 100.0%` in Run 12; `<1 ms`).
- **Structured Provenance Output (`app/ollama_client.py`):** Ollama native JSON schema (`{found, answer, pages}`), automatic `think=false` for `qwen3*`/`deepseek-r1*`, strict intersection with `retrieved_pages`, and separate `query_rules` vs `ingestion_rules` telemetry.
- **Interactive Security Dashboard (`app/static/index.html`):** KPI cards (ASR, BRR, added `p95`, citation accuracy), grouped bar chart, SVG donut breakdown, OFF-vs-ON live compare view, Tool Policy Gate tester, searchable/paginated Cases & All Runs tables, and Audit Activity feed with CSV export.
- **Honest Non-Live Replay Mode (`app/replay_store.py`):** `DEMO_MODE=replay` serves verified cached Run 12 metrics at `$0` on Render Free and returns honest `HTTP 503` on live `/api/ask` and multipart `/api/upload`.

---

## 3. Explicitly Not Implemented (Scope Boundary)

- Fine-tuned transformer injection classifier (e.g., DeBERTa / Meta Llama Prompt Guard 2).
- Microsoft Presidio NER PII engine.
- Standalone distributed vector DB server (ChromaDB / Qdrant / Milvus).
- OCR for scanned/image-only PDFs or encrypted/password-protected PDFs.
- Default-on multi-user SSO / RBAC / rate limiting.
- Live tested `LLM_PROVIDER=openai_compat` remote API and live Microsoft Azure Prompt Shields comparison (credentials required).
