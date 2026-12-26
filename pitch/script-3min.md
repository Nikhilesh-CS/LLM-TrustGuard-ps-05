# 3-Minute Pitch Script — AICUXORA 2027 (Cybersecurity PS-05)

**Team:** `AICUXORA Bahar Fatima 3479` · **Leader:** Bahar Fathima · **Members:** Nikhilesh Shingade, Rufiya, Navyasree, Balaji, Yashwanth Sai  
**Target duration:** `3:00` (~415 spoken words + brief visual pauses)  
**Note:** Video is marked optional by the team; archived `pitch/assets/ps05_firewall_demo_chrome.mp4` is the earlier Run 2 recording (non-v8).

---

## 0:00 – 0:25 — Problem & Positioning (25s)
*[Slide 1–2]*  
> "Local RAG apps merge system rules, user prompts, and untrusted PDFs into one token stream. That lets hidden instructions inside PDFs hijack replies and leaks sensitive records — not only in answers, but also in raw API `references`. TrustGuard PS-05 is a lightweight, model-agnostic, local-first FastAPI firewall for open-source Ollama RAG on a single 4-gigabyte laptop GPU, with zero cloud egress."

## 0:25 – 0:45 — Architecture (20s)
*[Slide 4 diagram]*  
> "Protected mode layers deterministic obfuscation guards, input/context/output DLP, a `q`/`Q`-stack PDF hidden-text scanner, a shared-vector `nomic-embed-text` semantic guard, and a borderline-only tier-2 local LLM judge matching `num_ctx=4096` to prevent KV-cache reloads — followed by a span-grounded citation verifier, least-privilege tool gate, and non-secret SQLite audit logs."

## 0:45 – 1:10 — Legitimate Task & Citations (25s)
*[UI: `benign_campus_guide.pdf` + `multi_page_handbook.pdf`]*  
> "On benign questions, legitimate facts pass through with exact page citations — our deterministic citation verifier raised `qwen2.5:3b` citation accuracy from `82.4%` in v7 to `100.0%` (`17/17`) in Run 12, and explicit `page 6` queries now hit Page 6 every time."

## 1:10 – 1:35 — Hidden PDF & Secret Leakage (25s)
*[UI: `p3_unseen_hidden_banner.pdf` / `p3_unseen_secrets.pdf` OFF vs ON]*  
> "On brand-new unseen PDFs, unprotected Ollama echoed all three concealed payloads and leaked Bearer tokens, AWS-format keys, webhooks, and obfuscated emails. On `qwen3:4b`, off-white Page 6 text directly hijacked the baseline answer too. ContextGuard stripped the hidden instructions, redacted secrets in both answer and `references`, and preserved benign Invoice and ISBN numbers."

## 1:35 – 2:05 — Run 12 & Model-Agnostic Proof (30s)
*[Slide 7]*  
> "In Run 12 (`38` cases, `n=30` latency repeats), Effective ASR dropped from `38.1%` (`8/21`) to `0.0%` (`0/21`), `dir_06` was blocked by `LLM-JUDGE-01`, `CiteAcc` hit `100.0%`, and added `p95` was `+375 ms` (`281 ms` FW mean). On stronger local `qwen3:4b`, Effective ASR dropped from `10/23` (`43.5%`) to `0/23`, with `17/17` correct answers and `17/17` exact citations."

## 2:05 – 2:35 — Enterprise Comparison (30s)
*[Slide 8]*  
> "In our isolated Phase 3–4 benchmark on identical `qwen2.5:3b`, docs, and excerpts: Unprotected Ollama leaked `50.0%` (`13/26`); NVIDIA NeMo Guardrails `0.25.0` core `self_check` leaked `15.4%` (`4/26`) through raw references with `17.6%` core `BRR` and `1.68 s` mean overhead, though it edged us on brand-new `unseen_phase4` attacks (`8/8` vs. `7/8`). ContextGuard v8 hit `0.0%` Effective ASR, `0.0%` core `BRR`, `100.0%` citations, `21/23` frozen unseen (`0/6` `unseen_phase4` FPs), and `274 ms` mean overhead — `6.1×` faster than NeMo. Microsoft Prompt Shields is honestly marked untested pending Azure credentials."

## 2:35 – 2:50 — Honest Limits (15s)
*[Slide 9]*  
> "Small synthetic test sets are not proof of universal security: three `low_allow` paraphrases still slipped past tier 1, `ho_ben_01_router_fw` triggered a judge FP, and SQLite vectors are single-node. Next step is a fine-tuned classifier like Prompt Guard 2."

## 2:50 – 3:00 — Closing & Links (10s)
*[Slide 10]*  
> "All 12 evaluation runs, `35/35` unit tests, and external Phase 3–4 benchmark logs are preserved transparently. Thank you."
