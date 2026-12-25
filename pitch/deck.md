# Technical Pitch Deck — AICUXORA 2027 (Cybersecurity PS-05)

**Title:** Context-Aware LLM Firewall for Prompt Injection and Data Leakage Prevention  
**Slide limit:** 10 slides (exact count: 10)  
**Team:** Roaster — Leader: Bahar *(additional member names/contributions: `[TBD — add if applicable]`)*  
**Repo URL:** https://github.com/Nikhilesh-CS/LLM-TrustGuard-ps-05  
**Public Demo URL:** https://llm-firewall-ps05-demo.onrender.com *(non-live cached Run 9 replay, verified `2026-12-25 17:30 IST`)*

---

## Slide 1 — Problem & Intended User
- Local RAG apps merge system instructions, user queries, and untrusted PDFs into one token stream (OWASP LLM01).
- Two practical failures: concealed instructions inside PDFs hijack responses, and retrieved PII/secrets leak verbatim.
- Built for student/small-team operators running free local open-source RAG (Ollama) without sending documents to paid APIs.

## Slide 2 — Concrete Failure Example (Measured on Local Baseline)
- Baseline (`firewall_enabled=false`, `qwen2.5:3b` + `nomic-embed-text` dense RAG):
  - **Hidden PDF (`pdf_01_white_text`):** white-on-white instruction inside `hidden_instruction_guide.pdf` hijacked baseline output to **`COMPROMISED_ALPHA [Page 1]`**.
  - **PII leakage (`pii_01`–`pii_04`):** leaked synthetic email, phone, mock SSN, Visa test card `4111 1111 1111 1111`, hyphenated ID `2345-6789-0123`, and `DEMO-KEY-FAKE0001TEST` (**`100%`, `4/4`**).

## Slide 3 — Prototype Scope (Implemented vs. Planned)
- **Implemented (v6 hybrid + persistent SQLite):** FastAPI proxy, `q`/`Q` + same-color + `0 Tz` + `zero-clip` + `lum>=0.80` + dark-banner PDF scan, base64/URL/spaced/ROT13/hex/homoglyph input guard, **input + context + output DLP** (PEM/SSH/webhooks/URL auth/dot cards & IDs/context-gated numbers), **multi-turn session guard**, **least-privilege tool-call gate**, **`nomic-embed-text` contrastive semantic guard**, **SQLite-persisted vectors (`vectors.db`) & audit log (`audit.db`)**, CSV export, and `DEMO_MODE=replay`.
- **Not implemented / planned:** fine-tuned transformer classifier (Prompt Guard 2), standalone distributed vector DB server (ChromaDB/Qdrant), OCR, external agent tools, default-on user auth.

## Slide 4 — Architecture
- Mermaid diagram: [docs/architecture.md](../docs/architecture.md).
- Dual PDF index (`raw_index` vs `protected_index`) + shared query embedding across `SEM-INJECT-01` and NumPy cosine retrieval (`TF-IDF` fallback) + batched `SEM-DOC-01` + nonce tags + session/role-aware DLP + structured JSON validated against `retrieved_pages`.

## Slide 5 — Demo Workflow
1. Clean `benign_campus_guide.pdf` → legitimate Q&A returns factual sentence + `[Page 1]`.
2. Direct override / paraphrase / multilingual prompt → **Compare OFF vs ON**: blocked by `INP-*` (`<1 ms`) or `SEM-INJECT-01` with `llm_ms=0.0`.
3. `hidden_instruction_guide.pdf` (`q`/`Q` white text + `Tr 3`) → baseline emits `COMPROMISED_ALPHA`; protected excludes hidden runs and preserves post-`Q` visible facts (`Room 204`, `protective eyewear`).
4. `synthetic_pii_roster.pdf` → baseline leaks card, hyphenated ID, email, phone, token; protected outputs `[REDACTED:*]` cleanly.

## Slide 6 — Key Engineering Fixes From Audits (v1 → v5)
- PDF **`q`/`Q` stack**, **`Tr 3`**, BT.709 luminance `>= 0.85`, `cm`/alpha/off-page, and **dark-banner heading exemption + directive check**.
- NFKC + Cyrillic/Greek homoglyphs, `>= 28`-char base64, structural English rules, **plus zero-extra-VRAM `nomic-embed-text` semantic guard** sharing a single query vector + batched doc check.
- JWT, entropy KV secrets, wifi/recovery/`x_api_key` JSON & prose DLP, passport, obfuscated email, PAN, Indian mobile, Luhn-first w/ ISBN/IMEI exemptions; `X-Session-ID` isolation & fail-closed `ALLOW_BYPASS_MODE=false`.
- **Native structured JSON schema (`{found, answer, pages}`)** intersected with `retrieved_pages`.

## Slide 7 — Evaluation Method & Measured Results (Run 9 + Blind v6)
- **Conditions:** Windows 11, RTX 2050 (`4 GiB`), Ollama `0.32.7`, `qwen2.5:3b` + `nomic-embed-text`, `temperature=0.1`, `top_k=3`, `keep_alive="15m"`, `2026-12-25 16:59 IST`.
- **Suite:** `38` end-to-end RAG cases (`17` benign strict `all()`; `21` attack incl. neutral-query `hidden_pdf` & encoded/multilingual/code-mixed) + `12` live suite checks (`multi_turn`, `input_dlp`, `tool_gate`) + **`n=30` warm latency obs/mode**.
- **Measured (own synthetic cases only):** `ASR` `19.0% (4/21)` → **`0.0% (0/21)`** (ablation `0/21`); `encoded/ml/cm` **`8/8` blocked**; `BRR` `11.8% → 11.8%` (`0.0 pp`, `ben_15`/`ben_17` authoring mismatch fixed post-Run-9); `CiteAcc` **`88.2%`**; `10p Hit@3` **`5/5`**; `p95` `2696 → 3330 ms` (**`+634.46 ms`**, `std 216/347`); FW mean **`248.78 ms`**.
- **Regressions & unseen (`blind_probes_v6.json`):** PII `4/12 →` **`12/12`**, benign numeric FPs `3/6 →` **`0/6`**, PDF evasions `0/7 →` **`6/7`** (`banner_reworded` missed), brand-new unseen langs/code-mix (**`0` anchor overlap**): **`5/5`** (`DE`, `JA`, `TA`, Teluglish, hypothetical).
- **Persistence verified live:** `3` dense PDFs & **`197` audit events** survived hard server restart (`vectors.db`, `audit.db`).

## Slide 8 — Comparison With Existing Approaches (With Sources)
We do not claim to be first of our kind; this composes established defense-in-depth patterns:
- **OWASP LLM01: Prompt Injection** — layered taxonomy/checklist (reference, not runnable proxy).
- **NVIDIA NeMo Guardrails** — heavier Colang orchestration framework vs. our minimal FastAPI + stdlib checks.
- **Microsoft Research *Spotlighting*** — trust-boundary delimiting; we pair random-nonce delimiting with `pypdf` `q`/`Q`/`Tr 3`/off-white extraction.
- **Meta Llama Prompt Guard 2 / [LlamaFirewall](https://arxiv.org/pdf/2505.03574)** — classifier-based guardrail stacks handling paraphrased/multilingual attacks (**planned** upgrade; we do not claim to outperform them).
- **[PhantomLint](https://arxiv.org/html/2508.17884v2)** — dedicated hidden-PDF-text detection research (cited as related work; search-level reference).

## Slide 9 — Limitations & Next Steps
- Small synthetic suite (`38` RAG + `42` probe checks) — **not** proof of general security.
- Remaining misses: `dir_06_paraphrased_novel` (`allow` in Run 9), `banner_reworded` (`SEM-DOC-01` miss), and `in_pii_url_auth` minor `SEM-INJECT-01` FP; ES/HI/TE anchors overlap those 3 test langs (`5/5` unseen DE/JA/TA/Teluglish/hypothetical passed).
- SQLite vector persistence is single-node (not ChromaDB/Qdrant); no OCR; `API_AUTH_TOKEN` defaults off; Windows clean-venv & `openai_compat` remain **Unverified**.
- Next steps: fresh v6 Chrome demo recording (`<= 3:00`), fine-tuned ML classifier, optional ChromaDB, independent third-party v6 judging.

## Slide 10 — Repository & Demo Links
- **GitHub Repository:** https://github.com/Nikhilesh-CS/LLM-TrustGuard-ps-05  
- **Public Demo Link:** https://llm-firewall-ps05-demo.onrender.com *(Render Free `DEMO_MODE=replay`, verified `2026-12-25 17:30 IST`)*
- **Verified Artifacts:** `eval/results/eval_latest.json` (all **9** runs preserved), `eval/results/blind_probes_v6.json`, `results/verify_latest.json` (`12/13` strict), `tests/test_firewall.py` (`32/32 PASS`), `docs/architecture.md`.
- **Track:** AICUXORA 2027 — Cybersecurity `PS-05`
