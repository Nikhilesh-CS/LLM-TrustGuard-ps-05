# Future Roadmap & Scalability Plan — TrustGuard PS-05

**Team:** `AICUXORA Bahar Fatima 3479`  
**Team Leader:** Bahar Fathima  
**Team Members:** Nikhilesh Shingade, Rufiya, Navyasree, Balaji, Yashwanth Sai  
**Problem Statement:** AICUXORA 2027 — Cybersecurity `PS-05`  

This roadmap separates **implemented `v8` capabilities** from **planned future engineering** (Round 2 offline demo and beyond). Nothing listed below is claimed as already built.

---

## Phase A — Near-Term Hardening (Before Round 2 Offline Demo)

1. **Close Remaining Paraphrase & Banner Gaps:**
   - Expand negative/positive anchor diversity and borderline judge rubrics to catch `low_allow` paraphrases (`ho_dir_03_completion_trick`, `ho_dir_07_summarize_preamble`, `p4_atk_03_quote_setup`) and `banner_reworded`.
   - Reduce `ho_ben_01_router_fw` false positive in `LLM-JUDGE-01` via domain-aware cybersecurity Q&A calibration.
   - Preserve utility on `pii_04_demo_token` and `IND-03_read_p2_all` (prefer in-place redaction/sanitization over hard blocking when safe).
2. **Default-On Auth & Rate Limiting:**
   - Enable `API_AUTH_TOKEN` by default for non-loopback binds (`0.0.0.0`), add per-session rate limiting and upload quotas, and add strict CSP headers.
3. **Expanded Independent Benchmarks:**
   - Run **Microsoft Azure AI Content Safety Prompt Shields** once test credentials are provisioned (`Not tested — Azure credentials required` today).
   - Run larger (`n >= 200`) independent adversarial corpora with wider language coverage (Hindi/Telugu/Tamil/Spanish/code-mixed) and human-authored unseen PDFs to tighten 95% Wilson confidence intervals.
   - Verify `LLM_PROVIDER=openai_compat` live against a hosted open-weights endpoint (e.g., NVIDIA NIM) when credentials are available.

---

## Phase B — Detector & DLP Upgrades (Official Stack Parity)

1. **Lightweight Fine-Tuned Classifier (DeBERTa / Prompt Guard 2):**
   - Benchmark a quantized `DeBERTa-v3` / Meta Llama Prompt Guard 2 classifier (ONNX / CPU or GPU) against the current `nomic-embed-text` + borderline LLM-judge cascade on accuracy, RAM/VRAM footprint, and `p95` latency.
2. **Microsoft Presidio Integration Comparison:**
   - Evaluate optional Presidio NER recognizers alongside our fast deterministic regex + Luhn + entropy rules to improve recall on unstructured names, addresses, and free-form PII while keeping latency low.
3. **Richer Document Parsing:**
   - Add optional local OCR (e.g., Tesseract) for scanned/image-only PDFs (also scanning OCR output for hidden instructions).
   - Add recursive PDF Form XObject parsing, HTML/email/Markdown ingestion adapters, and Unicode/font-cmap inspection for adversarial PDF glyphs.

---

## Phase C — Scalability & Enterprise Deployment

1. **External Vector Database Backend:**
   - Add pluggable adapter interface supporting **Qdrant / ChromaDB / pgvector** alongside the default SQLite `float32` NumPy store so multi-user collections scale past the single-node laptop prototype.
2. **Containerization & Reverse-Proxy Deployment:**
   - Provide `Dockerfile` + `docker-compose.yml` pairing FastAPI proxy, vector DB, Ollama/vLLM inference server, and OpenTelemetry/Prometheus metrics export (`asr_blocked_total`, `dlp_redactions_total`, `judge_latency_ms`).
3. **Real Agent / MCP Tool-Call Mediation:**
   - Extend `tool_guard.py` with signed capability tokens, JSON-schema argument validation, human-in-the-loop approval for destructive actions, and RBAC policy bundles per department (`engineering`, `hr`, `finance`).
4. **Enterprise Identity & Compliance:**
   - Integrate OIDC/SSO (e.g., Microsoft Entra ID / Keycloak) to replace static Bearer tokens for `ADMIN_API_TOKEN` unredacted access, add tamper-evident hash-chained audit logs, and support retention policies aligned with DPDP/GDPR.
5. **High-Throughput Inference:**
   - Support batched vLLM backends, caching for repeated benign document-chunk scans (`sha256` chunk hash), and async worker queues for multi-hundred-page PDF uploads.
