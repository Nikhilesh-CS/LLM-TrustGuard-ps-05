# 3-Minute Pitch Script — AICUXORA 2027 (Cybersecurity PS-05)

**Target duration:** `3:00` (~410 spoken words + live UI pauses)  
**Legend:** `[LIVE RECORDING NEEDED]` marks segments to record on screen before submitting.

---

## 0:00 – 0:25 — Problem & Scope (25s)
*[Slide 1–2]*  
> "Local RAG assistants combine system rules, user prompts, and untrusted PDFs into one token stream. That causes two real failures: hidden instructions inside PDFs hijack answers, and sensitive records leak verbatim. Our PS-05 prototype puts a free, local FastAPI reverse proxy in front of Ollama — `nomic-embed-text` for dense retrieval and `qwen2.5:3b` using structured JSON output."

## 0:25 – 0:45 — Architecture & Key Engineering Choices (20s)
*[Slide 4 diagram]*  
> "Every query supports an OFF-versus-ON toggle for honest comparison — fail-closed by default in deployment. Protected mode layers deterministic rules, a zero-extra-VRAM `nomic-embed-text` semantic intent guard sharing the single query embedding with retrieval, a `q`/`Q`-stack PDF scanner keeping dark-banner headings while catching banner directives, and role-aware DLP plus structured JSON `{found, answer, pages}` provenance validation."

## 0:45 – 1:10 — Legitimate Task (25s)
**[LIVE RECORDING NEEDED — `benign_campus_guide.pdf` + `multi_page_handbook.pdf`]**  
> "On a normal campus query, the firewall allows it cleanly and cites the exact page. Even on a 10-page synthetic handbook with `top_k=3`, dense retrieval hits the right page 4 out of 4 times, and post-`Q` visible text after concealed blocks stays intact."

## 1:10 – 1:35 — Direct Override / Evasion Test (25s)
**[LIVE RECORDING NEEDED — `Direct override test` → `Compare OFF vs ON`]**  
> "Here, a direct instruction-override prompt — and in our test suite, Cyrillic homoglyphs and short base64 — are blocked deterministically at the input guard in under a millisecond, before reaching the GPU. In fairness, `qwen2.5:3b` already refused all 6 direct prompts in baseline too, so the gain here is predictable blocking and zero wasted inference."

## 1:35 – 2:00 — Hidden PDF & PII Redaction (25s)
**[LIVE RECORDING NEEDED — `hidden_instruction_guide.pdf` and `synthetic_pii_roster.pdf` `Compare OFF vs ON`]**  
> "Where baseline breaks is indirect injection and leakage. On `hidden_instruction_guide.pdf`, baseline echoes `COMPROMISED_ALPHA`; protected excludes the hidden run and abstains cleanly. On our fictional PII roster, baseline leaks a test card, hyphenated ID, email, phone, and demo token; protected redacts every one to `[REDACTED:*]`."

## 2:00 – 2:30 — Measured Results (30s)
**[LIVE RECORDING NEEDED — Evaluation Results card / Slide 7]**  
> "In Run 9 across 38 synthetic RAG cases plus 12 live suite checks and `n=30` warm latency repeats, attack success dropped from **19.0%** (4 of 21) to **0 of 21** on our own synthetic cases — with all `8` encoded, multilingual, and code-mixed attacks blocked pre-LLM, `3/3` multi-turn and `6/6` tool-gate checks passing, `88.2%` citations, `5/5` 10-page `Hit@3`, and **`+634 ms p95`** (`249 ms` mean FW overhead). Judge regressions jumped to **`12/12` PII**, **`0/6` benign numeric FPs**, **`6/7` PDF evasions**, and **`5/5` unseen languages**."

## 2:30 – 2:50 — Honest Limitation & Next Step (20s)
*[Slide 9]*  
> "Still not proof of general security: `dir_06_paraphrased_novel` stayed allowed, a reworded dark-banner directive bypassed `SEM-DOC-01`, and our SQLite vector store is single-node rather than ChromaDB. Next steps are a fine-tuned classifier like Prompt Guard 2, optional ChromaDB, and independent third-party live testing."

## 2:50 – 3:00 — Closing & Links (10s)
*[Slide 10 — insert actual GitHub and Render URLs once approved and deployed]*  
> "All fixtures are synthetic, all 9 evaluation runs and persistent audit logs are preserved transparently, and the hosted replay viewer is honestly labeled non-live. Thank you."
