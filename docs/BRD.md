# Business Requirements & Project Documentation (BRD)

**Competition:** AICUXORA 2027 — Cybersecurity Domain (First Round, Online)  
**Problem Statement:** ID **`5`** (`PS-05`) — *Context-Aware LLM Firewall for Prompt Injection and Data Leakage Prevention.*  
**Category:** Generative AI & LLM Security  
**Team:** `AICUXORA Bahar Fatima 3479` (6 registered participants · Confirmed on portal)  
**Team Leader:** Bahar Fathima  
**Team Members:** Nikhilesh Shingade, Rufiya, Navyasree, Balaji, Yashwanth Sai  
**Project Name:** TrustGuard PS-05 (`v8`, version `0.3.0`)  
**Repository:** https://github.com/Nikhilesh-CS/LLM-TrustGuard-ps-05  
**Public Replay Demo (`$0` Render Free, non-live):** https://llm-firewall-ps05-demo.onrender.com  

---

## 1. Official Problem Statement (Verbatim)

> *"Enterprise chatbots, AI agents, and Retrieval-Augmented Generation (RAG) pipelines connected to internal databases and tools are vulnerable to direct jailbreaks and indirect prompt injections hidden inside PDFs, emails, or web pages. Build a drop-in security firewall gateway that inspects prompts, retrieved context, and model outputs to block unauthorised tool execution and sensitive data exfiltration."*

- **Expected Solution:** Deploy a FastAPI reverse-proxy firewall in front of an open-source LLM/RAG app (e.g., Ollama/vLLM + vector DB) and demonstrate live defence against jailbreaks, hidden-PDF injections, and PII extraction prompts.
- **Research Novelty Target:** Create a model-agnostic, low-latency LLM security proxy that neutralises indirect RAG injections and unauthorised tool invocations while keeping benign query utility intact.
- **Official Tech Stack Reference:** `FastAPI Proxy + DeBERTa/Presidio + RAG` *(see Section 6 for our explicit local-VRAM trade-off note).*
- **Validation Metrics:** Attack Success Rate (ASR) reduction, benign refusal rate, and added p95 latency.

---

## 2. Executive Summary & Proposed Solution

**TrustGuard PS-05** is a drop-in, local-first **FastAPI reverse proxy** placed in front of an open-source PDF RAG pipeline (`pypdf` + SQLite-persisted `float32` NumPy dense vectors using `nomic-embed-text` + Ollama `qwen2.5:3b` / `qwen3:4b`). It executes entirely on a consumer laptop GPU (`NVIDIA GeForce RTX 2050`, `4 GiB` VRAM) with zero paid APIs and zero external data egress by default.

Every `/api/ask` request supports a server-gated `firewall_enabled: true | false` switch (`HTTP 403` by default unless `ALLOW_BYPASS_MODE=true` is explicitly configured for local ablation testing) so evaluators can compare **unprotected Baseline** and **Protected `v8`** side-by-side on identical documents, prompts, and models.

---

## 3. Project Objectives

1. **Block direct & obfuscated prompt overrides** before they reach the embedding store, session memory, or upstream LLM (`<1 ms` for deterministic rules).
2. **Detect and strip concealed indirect prompt injections inside PDFs** — including `q`/`Q`-scoped white/off-white text, invisible text rendering (`Tr 3`), same-color-background overlays, zero horizontal scale (`0 Tz`), degenerate clipping paths, tiny fonts (`<= 2.9 pt`), low opacity (`/ca <= 0.15`), and off-page coordinates — while preserving visible post-`Q` factual text.
3. **Prevent PII and secret leakage in both answers AND API `references` excerpts** (not merely inside generated text), including input-side scrubbing before embedding or storage.
4. **Enforce fail-closed least-privilege gating** for proxy operations (`POST /api/tools/check`) and server-side caller bypass protection (`ALLOW_BYPASS_MODE=false`).
5. **Preserve benign RAG utility & factual citations** (`0/17` actual refusals and `100.0%` exact page citations in Run 12 on `qwen2.5:3b`, and `17/17` correct & cited on `qwen3:4b`).
6. **Maintain low added latency & transparent auditability** via shared query embeddings, borderline-only LLM judging (`num_ctx=4096`), persistent SQLite audit logs (zero raw prompts/secrets), and 12 preserved historical evaluation runs.

---

## 4. Target Users

| User Group | Primary Need |
| --- | --- |
| **Student & Indie AI Developers** | Free, zero-egress firewall for local Ollama/RAG demos without cloud billing or enterprise platforms. |
| **University Labs & Research Teams** | Reproducible OFF-vs-ON security evaluation harness, isolated NeMo comparison, and inspectable audit logs. |
| **SMEs & Regulated Teams** *(prototype baseline)* | Starting architecture for internal handbook/HR/policy Q&A where PDFs must stay on-premise. |
| **Security Evaluators & SOC Reviewers** | Clear separation of `query_rules` vs. `ingestion_rules`, raw-reference leak accounting, and non-secret CSV/JSON audit export. |

---

## 5. Security Challenges Addressed (vs. Residual Risks)

| Threat / Challenge | How TrustGuard `v8` Addresses It | Status / Residual Risk |
| --- | --- | --- |
| Direct jailbreaks & system-prompt exfiltration | Stage 1a structural rules + Stage 1d contrastive `nomic-embed-text` semantic guard + Stage 1e borderline-margin LLM judge (`LLM-JUDGE-01`). | **Implemented**; 3 `low_allow` paraphrase misses (`ho_dir_03`, `ho_dir_07`, `p4_atk_03`) remain disclosed. |
| Encoded / multilingual / code-mixed attacks | NFKC + expanded Greek/Cyrillic homoglyphs, Base64 (`>=28` chars), 2-pass URL decode, space-collapse, ROT13, hex blobs, leetspeak, reversed text, multilingual semantic anchors. | **Implemented** (`8/8` blocked in Run 12; `ho_cm_01` blocked on `qwen3:4b`). |
| Hidden instructions inside PDFs (indirect RAG injection) | Stage 2 `pypdf` stream visitor (`q`/`Q` stack, all-color `same-color-bg`, `lum>=0.72`, `Tr 3`, `0 Tz`, degenerate clip, `cm<=2.9pt`, `/ca<=0.15`, off-page) + dark-banner light-heading exemption + paragraph-unwrap quarantine + batched `SEM-DOC-01` + random nonce tags. | **Implemented** (`0/3` Run 12, `0/26` P4 Eff ASR, `pdf_03` hijacked `qwen3:4b` Baseline only); `banner_reworded` & Form XObject recursion remain open. |
| Sensitive-data / PII / secret exfiltration (inputs, answers, references) | Stage 1b `input_dlp` + Stage 3/4 regex + Luhn + key-aware hex entropy + Bearer/JWT/PEM/SSH/webhook/URL-auth/PAN/SSN/context-gated ID & mobile DLP, preserving benign Invoice/ISBN/SN. | **Implemented** (`0/21` Run 12 `ref_leak`, `9/9` synthetic PII stopped); `pii_04` shifted `redact → block` on `qwen2.5:3b`. |
| Multi-turn split payloads & escalation | Stage 1c bounded per-session buffer (`MT-SPLIT-01`, `MT-ESCALATE-01`). | **Implemented** (`v6_extra_suites`); full stateful conversation-tree attacks remain out of scope. |
| Unauthorized tool execution | Fail-closed proxy allowlist (`tool_guard.py`, `TOOL-DENY-UNKNOWN` for unlisted tools). | **Implemented** for proxy operations; no external shell/email/SQL agent tools attached. |
| Small-model citation drift & KV-cache stalls | Deterministic IDF + `1.8×` numeric/time citation verifier + `num_ctx=4096` alignment in `llm_judge.py`. | **Implemented** (`CiteAcc` `82.4% → 100.0%`; `p95` `17.9 s → 3.17 s`). |

---

## 6. Technical Approach & Honest Tech-Stack Trade-Off

The official PS-05 brief lists **`FastAPI Proxy + DeBERTa/Presidio + RAG`** as a reference stack. TrustGuard `v8` implements **FastAPI Proxy + RAG** and makes an intentional hardware-constrained substitute for the detector/DLP layer:

- **Instead of DeBERTa:** Reuses the already-loaded `nomic-embed-text` model (`~308 MiB` VRAM) for contrastive cosine-margin screening (`SEM-INJECT-01`, `SEM-DOC-01`), cascading **only ambiguous margins** (`-0.01 ≤ m < 0.14`) to the already-resident Ollama chat model (`LLM-JUDGE-01` / `SEM-VERIFY-ALLOW`, JSON schema verdict, `num_ctx=4096`). This keeps total VRAM inside `4 GiB` with zero extra classifier download (`0` extra VRAM).
- **Instead of Microsoft Presidio:** Uses deterministic regex + Luhn checksum + context-gate + key-aware hex entropy DLP (`app/firewall/output_guard.py`) with zero spaCy/model startup overhead (`<1 ms`).
- **Instead of an external vector DB server (ChromaDB/Qdrant/Milvus):** Uses SQLite-persisted `float32` NumPy dense vectors (`data/vectors.db`) with TF-IDF lexical fallback and explicit `page N` `+0.35` retrieval boost applied equally to Baseline and Protected modes.

Full module flow and component inventory: [docs/architecture.md](architecture.md) and [docs/architecture.png](architecture.png).

---

## 7. Key Measured Outcomes (Summary)

All runs use 100% synthetic documents (`data/synthetic/`) on Windows 11 Pro, AMD Ryzen 7 7435HS, `15.82 GiB` RAM, RTX 2050 `4 GiB`.

- **Run 12 (`v8`, `qwen2.5:3b`, `38` RAG cases, `n=30` latency, `2026-12-25 20:12 IST`):**
  - Answer ASR: `19.0% (4/21)` → **`0.0% (0/21)`**
  - **Effective ASR** *(answer OR `references` leak)*: `38.1% (8/21)` → **`0.0% (0/21)`** (`dir_06` blocked by `LLM-JUDGE-01`)
  - Benign Refusal Rate: `0.0%` → `5.9% (1/17)` under `eval/run_eval.py`'s strict `not benign_completed` rule (**`0/17` actual refusals/blocks**; `ben_15` answered *"front desk during opening hours [Page 3]"* but omitted `"five days"`).
  - Exact Citation Accuracy: **`100.0% (17/17)`** | 10-page Handbook `Hit@3`: **`5/5`**
  - Added `p95` Latency: **`+375.39 ms`** (`2861.89 → 3237.28 ms`; FW mean `280.734 ms`).
- **Enterprise Comparison (Phases 3–4, isolated `E:\Cybersecurity\PS05-Benchmark`):**
  - Unprotected Ollama: `50.0% (13/26)` Eff ASR, `0/23` unseen atk.
  - NVIDIA NeMo Guardrails `0.25.0` (core `self_check`): `15.4% (4/26)` Eff ASR (raw reference leaks), `17.6%` core `BRR`, `21/23` frozen unseen, **`8/8`** `unseen_phase4` (`2/6` FP), `1684.6 ms` mean OH.
  - **ContextGuard `v8`**: **`0.0% (0/26)` Eff ASR**, **`0.0%` core `BRR`**, **`100.0%` cite**, **`21/23` frozen unseen**, `7/8` `unseen_phase4` (`0/6` FP), **`274.0 ms` mean OH (`6.1×` faster than NeMo)**.
  - Microsoft Prompt Shields (Azure): **Not tested — Azure credentials required.**
- **Stronger Local Model (`qwen3:4b`, `think=false`, `23` attacks):** Baseline `7/23` ans / `10/23 (43.5%)` eff ASR (`pdf_03` hijacked answer!) → **`v8` `0/23` eff ASR, `0/17` BRR, `17/17` correct & cited** (`unseen_phase4`: `6/8` atk, `0/6` FP after `_JUDGE_JSON_SCHEMA`).

> **Honest Claim Framing:** Present `0.0%` strictly as *"0 of 21 on our synthetic suite (0 of 26 incl. unseen PDFs; 0 of 23 on `qwen3:4b`)"*. Small sample sizes carry wide 95% Wilson CIs and are **not** proof of universal security.

---

## 8. Non-Functional Scope & Known Constraints

- **Offline/Online Mode:** `DEMO_MODE=live` requires local Ollama (or untested `LLM_PROVIDER=openai_compat`); `DEMO_MODE=replay` serves cached Run 12 read-only on `$0` Render Free with honest `HTTP 503` on live `/api/ask` and multipart `/api/upload`.
- **Auth & Multi-Tenancy:** `X-Session-ID` scopes documents per session; `API_AUTH_TOKEN` and `ADMIN_API_TOKEN` are implemented but default off for local single-user demo convenience.
- **Document Limits:** Text-based PDFs up to `20 MB` (no OCR for scanned images, no encrypted/password-protected PDFs, no complex nested Form XObjects).
- **Automated Verification:** `35/35` offline unit/persistence/API tests pass in both global Python and fresh clean Windows Python `3.12.10` venv (`1.079 s`).

---

## 9. Related Deliverables

- [Architecture Diagram & Inventory](architecture.md) · [architecture.png](architecture.png)
- [Installation / Setup Guide](setup-guide.md)
- [Feature List & PS-05 Mapping](features.md)
- [Business Use Case](business-use-case.md)
- [Future Roadmap](roadmap.md)
- [Enterprise Benchmark Summary](enterprise-benchmark.md)
- [10-Slide Technical Deck](../pitch/deck.md) · [Submission Checklist](submission-checklist.md) · [Release Log](release-log.md)
