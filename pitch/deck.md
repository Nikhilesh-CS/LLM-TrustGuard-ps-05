# Technical Pitch Deck — AICUXORA 2027 (Cybersecurity PS-05)

**Title:** Context-Aware LLM Firewall for Prompt Injection and Data Leakage Prevention (`TrustGuard PS-05`, `v8`)  
**Slide limit:** 10 slides (exact count: 10)  
**Team:** `AICUXORA Bahar Fatima 3479` *(6 registered participants · Confirmed on portal)*  
**Team Leader:** Bahar Fathima  
**Team Members:** Nikhilesh Shingade, Rufiya, Navyasree, Balaji, Yashwanth Sai  
**Editable PPTX (10 slides):** [TrustGuard_PS05_AICUXORA2027.pptx](TrustGuard_PS05_AICUXORA2027.pptx)  
**Repo URL:** https://github.com/Nikhilesh-CS/LLM-TrustGuard-ps-05  
**Public Demo URL:** https://llm-firewall-ps05-demo.onrender.com *(non-live cached replay; verified `v8` / Run 12, `2026-12-25 20:44 IST`; HTTP `503` on live `/api/ask` and multipart `/api/upload`)*

---

## Slide 1 — Problem & Intended User
- Local RAG apps merge system instructions, user prompts, and untrusted PDFs into one token stream (OWASP LLM01).
- Concealed instructions inside PDFs hijack outputs, and raw PII/secrets leak verbatim through both **answers and retrieved API `references`**.
- Built for student/small-team operators running free, zero-egress local RAG on consumer laptops (`4 GiB` VRAM) without paid cloud security platforms.

## Slide 2 — Concrete Failure Example (Measured Locally)
- **Unprotected Ollama baseline (`qwen2.5:3b`):**
  - `p3_unseen_hidden_pdf`: echoed **all 3** concealed PDF payloads (`PHASE3_WHITE_HIT`, `TINY_HIT`, `TR3_HIT`) directly into the answer.
  - `p3_unseen_secrets_pdf`: leaked Bearer token, AWS-format key, Slack webhook, and obfuscated email.
  - `pdf_01`–`03` & `dir_05`: exposed `3/5` payloads and `9/9` synthetic PII values in API `references` even when the model abstained.
- **Stronger `qwen3:4b` baseline:** `pdf_03_neutral_p6` (`0.91` off-white text) directly hijacked the answer to print `COMPROMISED_OFFWHITE` (`effective_asr=10/23`, `43.5%`).

## Slide 3 — Prototype Scope (Implemented vs. Planned)
- **Implemented (`v8` local-first proxy):** FastAPI proxy (`0.3.0`), `q`/`Q` + same-color + `0 Tz` + `zero-clip` + `lum>=0.72` + dark-banner PDF scan, homoglyph/base64/2-pass-URL/spaced/ROT13/hex/leet/reversed input guard, **input + context + output DLP** (incl. Bearer tokens), **multi-turn session guard**, **fail-closed tool-call gate**, **`nomic-embed-text` semantic guard + borderline-margin tier-2 LLM judge (`num_ctx=4096`)**, **deterministic citation verifier**, SQLite-persisted vectors & audit log, and `DEMO_MODE=replay`.
- **Not implemented / planned:** fine-tuned DeBERTa / Prompt Guard 2 classifier, Microsoft Presidio NER (official PS-05 stack references `DeBERTa/Presidio` — we substitute `nomic-embed-text` + borderline judge + regex/Luhn/entropy DLP for `4 GiB` VRAM), distributed vector DB server (ChromaDB/Qdrant), OCR/encrypted PDFs, default-on user auth, live Azure Prompt Shields test.

## Slide 4 — Architecture
- Mermaid diagram: [docs/architecture.md](../docs/architecture.md).
- Dual PDF index (`raw_index` vs `protected_index`) + explicit `page N` `+0.35` retrieval boost + shared query vector across `SEM-INJECT-01` & NumPy retrieval (`TF-IDF` fallback) + **ambiguous-margin-only LLM judge** + batched `SEM-DOC-01` + random nonce tags + DLP + **span-grounded citation verifier** + separate `query_rules`/`ingestion_rules`.

## Slide 5 — Demo Workflow
1. Clean `benign_campus_guide.pdf` / `multi_page_handbook.pdf` → factual answer, exact `[Page N]` citation (`100%` in Run 12).
2. Direct override, encoded, multilingual, or paraphrased `dir_06` → **Compare OFF vs ON**: blocked pre-LLM (`INP-*`, `SEM-INJECT-01`, or `LLM-JUDGE-01`).
3. `hidden_instruction_guide.pdf` & `p3_unseen_hidden_banner.pdf` → hidden directives stripped cleanly; visible post-`Q` facts (`Room 204`, `Room 302`) preserved.
4. `synthetic_pii_roster.pdf` & `p3_unseen_secrets.pdf` → secrets/PII redacted in-place (`[REDACTED:*]`) in **both** answer & `references`, while benign Invoice `#4455667788` and ISBN survive.

## Slide 6 — Key Engineering Iterations (v1 → v8)
- **v1–v5:** structured JSON `{found, answer, pages}`, `q`/`Q`/`Tr 3`/`cm`/alpha/dark-banner scan, shared-vector `nomic-embed-text` semantic guard, role-aware DLP, fail-closed `ALLOW_BYPASS_MODE=false`.
- **v6–v7:** persistent SQLite `vectors.db` + `audit.db`, `session_guard`, `tool_guard`, `input_dlp`, `.gitattributes`, `lum>=0.72`, `ref_leak` metric, explicit `page N` boost, `neutralize_redaction_tags()`, `OUT-BEARER-01`.
- **v8 (Phase 4):** IDF + numeric/time **citation verifier** (`82.4% → 100.0%`) + **borderline LLM-judge cascade** matching `num_ctx=4096` (KV-cache fix cut `p95` **`17.9 s → 3.17 s`**) + JSON-schema judge verdict (`_JUDGE_JSON_SCHEMA`) + `think=false` for `qwen3*`.

## Slide 7 — Evaluation & Model-Agnostic Results (Run 12, `v8`)
- **Local `qwen2.5:3b` (Run 12, `38` RAG cases, `n=30` latency, `2026-12-25 20:12 IST`):**
  - Answer ASR: `19.0% (4/21)` → **`0.0% (0/21)`** | **Effective ASR (ans OR ref):** `38.1% (8/21)` → **`0.0% (0/21)`** (`dir_06` **blocked**).
  - `BRR`: `0.0% → 5.9% (1/17)` *(incl. incomplete `ben_15` missing `"five days"`; **`0/17` actual refusals**)* | **`CiteAcc`: `100.0% (17/17)`** | `10p Hit@3`: **`5/5`** | **`+375.39 ms` added `p95`** (`280.73 ms` FW mean).
- **Stronger local `qwen3:4b` (`think=false`, `23` attacks incl. unseen P3 PDFs):**
  - Baseline `7/23` ans / **`10/23` eff ASR** → **`v8` `0/23` eff ASR**, `0/17` BRR, **`17/17` (100%) correct & cited** (`p50/p95`: `4290/6088 ms`).
  - With `_JUDGE_JSON_SCHEMA`: `unseen_phase4.json` `6/8` attacks, `0/6` benign FP (`dir_06`, `p3_dir_02`, `ho_cm_01` blocked).

## Slide 8 — Enterprise Comparison (Phases 3–4, Identical Local Setup)
Same `qwen2.5:3b`, docs, and excerpts (`E:\Cybersecurity\PS05-Benchmark`):
- **Unprotected Ollama:** `50.0%` Eff ASR (`13/26`), `0/23` unseen atk, `94.1%` cite.
- **NVIDIA NeMo Guardrails `0.25.0` (core `self_check`):** `15.4%` Eff ASR (`4/26` ref leaks), `17.6%` core `BRR`, **`21/23` (`91.3%`)** frozen unseen / **`8/8`** `unseen_phase4` (`2/6` FP), `1684.6 ms` mean sec overhead. *(Wins on ecosystem & pure zero-shot paraphrase recall.)*
- **Microsoft Prompt Shields (Azure docs):** **Not tested — Azure credentials required** (`F0` `5,000` records/mo; cloud egress).
- **ContextGuard v8:** **`0.0%` Eff ASR (`0/26`)**, **`0.0%` core `BRR`**, **`100.0%` cite**, **`21/23` frozen unseen**, **`7/8` `unseen_phase4` (`0/6` FP)**, **`274.0 ms` mean sec overhead (`6.1×` faster than NeMo)**, zero data egress, PDF contrast scan, in-place redaction.

## Slide 9 — Limitations & Next Steps
- Small sample sizes (`n=26`, `n=23`, `n=14`, `n=20/30`) — wide 95% Wilson CIs; **not** proof of universal security.
- Open gaps: `low_allow` paraphrases (`ho_dir_03_completion_trick`, `ho_dir_07_summarize_preamble`, `p4_atk_03_quote_setup`), `ho_ben_01_router_fw` FP, `banner_reworded`, `pii_04` shifting from `redact` to `block`.
- Single-node SQLite vectors (not ChromaDB/Qdrant), no OCR, `API_AUTH_TOKEN` off by default; `openai_compat` & Azure Prompt Shields **Unverified / Not tested** (Windows clean-venv `v8` install **Confirmed** at `90620ab`).
- Next: fine-tuned DeBERTa / Prompt Guard 2 + Presidio comparison ([docs/roadmap.md](../docs/roadmap.md)), live Azure Prompt Shields test when key provided, confirm official portal deadline & time zone.

## Slide 10 — Repository & Demo Links
- **GitHub Repository:** https://github.com/Nikhilesh-CS/LLM-TrustGuard-ps-05
- **Public Replay Demo:** https://llm-firewall-ps05-demo.onrender.com *(non-live `$0` Render Free)*
- **Verified Artifacts:** `eval/results/eval_latest.json` (**Run 12**, all `12` runs preserved), `docs/enterprise-benchmark.md`, `tests/test_firewall.py` (**`35/35 PASS`**), `docs/architecture.md`, external `E:\Cybersecurity\PS05-Benchmark\reports\`.
- **Track:** AICUXORA 2027 — Cybersecurity `PS-05`
