# Business Use Case — TrustGuard PS-05

**Team:** `AICUXORA Bahar Fatima 3479`  
**Team Leader:** Bahar Fathima  
**Team Members:** Nikhilesh Shingade, Rufiya, Navyasree, Balaji, Yashwanth Sai  
**Problem Statement:** AICUXORA 2027 — Cybersecurity `PS-05`  

---

## 1. Real-World Cybersecurity Challenge

Organizations, universities, and developers increasingly connect open-source LLMs to internal PDFs (HR policies, SOPs, legal contracts, campus handbooks, incident reports) using Retrieval-Augmented Generation (RAG). Without a context-aware security gateway:

1. **Indirect Prompt Injection (OWASP LLM01):** Untrusted PDFs submitted by vendors, students, or third parties can embed white-on-white, invisible (`Tr 3`), tiny, or low-opacity directives that hijack answers once retrieved into the model prompt.
2. **Silent API Reference Leakage:** Even when an LLM politely refuses to answer a PII query, standard RAG APIs still return raw retrieved document excerpts (`references`) containing emails, phone numbers, card numbers, SSNs, PANs, API keys, or Bearer tokens.
3. **Cloud Data-Egress & Cost Barrier:** Enterprise cloud guardrails require sending sensitive documents to external APIs, recurring per-token billing, and credentials that student teams, clinics, legal chambers, or privacy-sensitive SMEs often cannot adopt.

---

## 2. How TrustGuard PS-05 Addresses These Challenges

| Stakeholder | Real-World Problem | Benefit Delivered by Prototype |
| --- | --- | --- |
| **Educational Institutions & Campus Portals** | Student/faculty Q&A bots ingest handbooks and uploaded forms that may contain spoofed text or personal details. | Local `$0` FastAPI proxy scrubs hidden PDF directives and redacts personal records while preserving `100.0%` exact page citations in Run 12 (`qwen2.5:3b` and `qwen3:4b`). |
| **Small Businesses & Legal / HR Teams** | Cannot afford enterprise security subscriptions or send confidential contracts to third-party cloud APIs. | Zero cloud egress on consumer hardware (`4 GiB` VRAM); in-place `[REDACTED:*]` scrubbing keeps benign business IDs (Invoice `#4455667788`, ISBN, `SN`) usable. |
| **Developers & AI Security Teams** | Need repeatable pre-deployment evidence that guardrails reduce leaks without breaking retrieval or exploding latency. | Drop-in proxy with server-locked `ALLOW_BYPASS_MODE=false`, 3-way ablation harness, `ref_leak` accounting, non-secret SQLite audit logs (CSV/JSON export), and `274 ms` mean security overhead (`6.1×` lower than NeMo `0.25.0` core rails in our local benchmark). |
| **Individuals & Privacy-First Hobbyists** | Running local Ollama RAG over personal tax/medical/study PDFs with zero visibility into prompt injection risk. | Free, pinned 7-package Python install with no accounts, no telemetry, and full source transparency. |

---

## 3. Illustrative Operational Impact (Strictly Based on Measured Prototype Data)

- **Reference-leak exposure eliminated on synthetic suite:** In Run 12 (`qwen2.5:3b`), unprotected RAG leaked PII/payloads through API `references` on **`8/21` (`38.1%`)** attacks even though generated answers leaked only `4/21` (`19.0%`). Protected `v8` reduced both answer and effective ASR to **`0/21` (`0.0%`)**.
- **Modest hardware & zero API spend:** Runs locally on an RTX 2050 (`4 GiB` VRAM) with `0` extra VRAM for security layers and `166.5 MiB` Python RAM during Phase 4 benchmarking.
- **Balanced utility vs. latency:** Added `p95` latency was **`+375.39 ms`** (`n=30`, Run 12) while keeping `0/17` actual refusals and `17/17` exact page citations — demonstrating practicality for interactive document Q&A.

*Scope disclaimer: These measurements come from small synthetic benchmarks (`n=21–26` attacks, `n=17` benign) and illustrate prototype viability rather than production compliance certification (e.g., SOC 2, ISO 27001, DPDP/GDPR).*
