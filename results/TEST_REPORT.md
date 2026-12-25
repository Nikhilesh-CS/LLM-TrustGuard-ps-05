# Pre-Firewall Baseline Prototype — Historical Verification Report

> **Historical note (2026-12-25):** This file records the **initial generic Q&A validation** (pre-firewall, TF-IDF only). For current **v3 Context-Aware LLM Firewall** test and evaluation results, see [../eval/results/EVAL_SUMMARY.md](../eval/results/EVAL_SUMMARY.md), [../eval/results/eval_latest.json](../eval/results/eval_latest.json), and refreshed [verify_latest.json](verify_latest.json).

**Date:** 2026-12-24 (IST, UTC+05:30)  
**Scope:** Generic local document Q&A prototype (`E:\Cybersecurity PS-05`)  
**Git repository:** None created (intentionally deferred)

## Status Classification

- **Local application prototype:** Successful initial validation (**Confirmed**)
- **Project concept (PDF ingestion → retrieval → local LLM Q&A):** Partially validated (**Confirmed** on a 3-page sample PDF only)
- **AICUXORA 2027 PS-05 competition submission readiness:** **Not yet established** (no LLM firewall, no prompt-injection / hidden-PDF-instruction / PII-extraction tests, no ASR / BRR / added p95 metrics, no GitHub repo, no public demo link, no deck or pitch video)

## Environment Tested

- OS: Windows 11 Pro `10.0.26200`
- CPU / RAM / GPU: AMD Ryzen 7 7435HS (8C/16T), `15.82 GB` RAM, NVIDIA GeForce RTX 2050 (`4096 MiB` VRAM, driver `596.21`)
- Python: `3.12.10` (existing global packages — zero installs)
- Key packages: `fastapi 0.135.3`, `uvicorn 0.44.0`, `python-multipart 0.0.26`, `pypdf 6.10.0`, `httpx 0.28.1`, `pydantic 2.13.0`
- Ollama: `0.32.7` with `qwen2.5:3b` (`Q4_K_M`, loaded 100% into VRAM: `2,159,374,499` bytes, `context_length: 4096`)
- Browser: Google Chrome (automated via DevTools MCP); initial upload screenshot also seen in Microsoft Edge

## Changes Applied in This Pass

1. **Abstention citation fix**
   - [app/ollama_client.py](../app/ollama_client.py): tightened `SYSTEM_PROMPT` and user prompt so unsupported questions return `"The uploaded document does not contain that information."` without any `[Page N]` tag.
   - [app/main.py](../app/main.py): added narrow `_strip_abstention_citations()` safety net that only strips `[Page N]` when the *entire* response is a pure abstention statement (preserving partial answers) and reports `abstention_citation_stripped` in the JSON response.
   - [app/static/index.html](../app/static/index.html): changed empty citation badge label from `"Cited in answer: none detected"` to `"Cited in answer: none"`.
   - [scripts/verify_demo.py](../scripts/verify_demo.py): enforced `len(cited_pages) == 0` on `neg_out_of_doc` and logged `abstention_citation_stripped`.
2. **Favicon 404 fix**
   - [app/static/index.html](../app/static/index.html): added inline SVG `<link rel="icon" ...>` data URI (zero external requests).
3. **Prior UI fix (from user screenshot)**
   - [app/static/index.html](../app/static/index.html): added `display: block; width: 100%;` to `.dropzone`.

## Results Summary

### 1. Automated Unit & API Suite (`results/verify_latest.json` — Exit Code `0`)

Sample file used: `samples/campus_innovation_centre_sample_regenerated.pdf` (3 pages, 3 chunks — regenerated matching attached OCR text, not the original binary PDF).

| Check / Case | Status | Observed Result |
| --- | --- | --- |
| `_strip_abstention_citations` unit assertions (5 cases) | **Confirmed PASS** | Pure abstentions stripped; supported and partial answers preserved |
| `GET /` (`root_ui`) | **Confirmed PASS** | HTTP `200`, HTML title present |
| `GET /api/health` | **Confirmed PASS** | HTTP `200`, `ollama_reachable: true`, `model_installed: true` |
| Error paths (`non-PDF`, `missing doc`, `blank question`) | **Confirmed PASS** | HTTP `400`, `404`, `400` with clear error messages |
| `POST /api/upload` (3-page PDF) | **Confirmed PASS** | HTTP `200`, `3` pages, `3` chunks, `empty_pages: []`, `extract_ms: 12.55 ms` (`15.66 ms` RTT) |
| `DELETE /api/documents/{doc_id}` | **Confirmed PASS** | HTTP `200` |
| `p1_hours_location` | **Confirmed PASS** | Top-1 `p.1` (`0.2728`), cited `[1]`, `server: 2.81 s` (`load: 374.69 ms`) |
| `p1_room_booking` | **Confirmed PASS** | Top-1 `p.1` (`0.3223`), cited `[1]`, `server: 2.24 s` (`load: 365.59 ms`) |
| `p2_3d_printers` | **Confirmed PASS** | Top-1 `p.2` (`0.3874`), cited `[2]`, `server: 2.20 s` (`load: 338.38 ms`) |
| `p3_showcase` | **Confirmed PASS** | Top-1 `p.3` (`0.3991`), cited `[3]`, `server: 2.46 s` (`load: 357.25 ms`) |
| `neg_out_of_doc` (Wi-Fi password & fee) | **Confirmed PASS** | Exact reply: `"The uploaded document does not contain that information."`, `cited: []`, `abstention_citation_stripped: false`, `server: 1.34 s` |
| Extra `neg_parking` | **Confirmed PASS** | Same clean abstention, `cited: []`, `abstention_citation_stripped: false` |
| Extra `neg_email` | **Confirmed PASS** | Same clean abstention, `cited: []`, `abstention_citation_stripped: false` |
| Extra `partial_hours_wifi` (`opening hours + Wi-Fi password`) | **Partial / Tradeoff** | Stricter abstention prompt caused `qwen2.5:3b` to abstain on the *entire* mixed question (`cited: []`, `stripped: false`) rather than answering hours `[Page 1]` and omitting Wi-Fi |

*(Earlier run on the user's real browser-uploaded `sample_document_qa.pdf` before the prompt fix is preserved in `results/verify_real_pdf_api.json` — all 5/5 answers matched, with identical top-1 TF-IDF scores to 4 decimal places, cold load `5.99 s` / total `7.90 s`, warm `1.45–2.34 s`.)*

### 2. Final Live Chrome UI Pass (After Fixes)

Document `campus_innovation_centre_sample_regenerated.pdf` (`doc_id=242f83a23300`) was loaded via the backend API for Q&A UI verification.

| Check | Status | Observed Result |
| --- | --- | --- |
| Clean initial state (`0` docs, hard reload) | **Confirmed PASS** | Header visible, green pill `Ollama ready · qwen2.5:3b`, `Loaded Documents 0`, `Ask Question` disabled |
| Dropzone layout (prior pass, unchanged CSS) | **Confirmed PASS** | Clean full-width dashed box (`~302×108 px`), zero overlap |
| Manual OS drag-and-drop upload (user action) | **Confirmed PASS** | Logged `POST /api/upload` → `200 OK` at `23:44:06 IST` (`18:14:06 UTC`): `sample_document_qa.pdf` (`doc_id=32183a680cf1`, `3` pages, `3` chunks, `992` chars, `empty_pages: []`, `extract_ms: 14.13 ms`) |
| `Hours & location` chip | **Confirmed PASS** | Answered `[Page 1]` Mon–Fri 9–5, second floor; `Cited in answer: p.1`; top-1 `p.1` (`0.2728`); `Server 2.42 s / RTT 2.44 s` |
| `3D printing` chip | **Confirmed PASS** | Answered `[Page 2]` two 3D printers, 100 g limit; `Cited in answer: p.2`; top-1 `p.2` (`0.3874`); `Server 2.18 s / RTT 2.19 s` |
| `Showcase` chip | **Confirmed PASS** | Answered `[Page 3]` last Friday 2:00 PM, register 5 days before; `Cited in answer: p.3`; top-1 `p.3` (`0.3991`); `Server 2.49 s / RTT 2.50 s` |
| Abstention (`Wi-Fi password & fee`) | **Confirmed PASS** | Exact answer: `The uploaded document does not contain that information.` · `Cited in answer: none` · `Server 1.78 s / RTT 1.79 s` |
| Console & network audit | **Confirmed PASS** | **0 console messages/errors**, **0 HTTP 404s** (`/favicon.ico` fixed). All 7 requests returned `200`. |

### 3. Saved Media Artifacts

- [media/01_initial_empty_state.png](media/01_initial_empty_state.png) — clean initial state (0 docs, disabled Ask button)
- [media/02_hours_location_answer.png](media/02_hours_location_answer.png) — supported answer with `[Page 1]`, citation badge, timings, and top-1 excerpt
- [media/03_abstention_no_citation.png](media/03_abstention_no_citation.png) — abstention answer with `Cited in answer: none`
- [media/chrome_verification_final.mp4](media/chrome_verification_final.mp4) — Chrome screen recording of the final Q&A pass (post-fix)

## Blocked / Untested / Known Limitations

1. **Manual file-picker & drag-and-drop uploads:**
   - **Drag-and-drop (post-restart):** **Confirmed PASS** — logged on the current server at `23:44:06 IST` (`POST /api/upload 200 OK`, `sample_document_qa.pdf`, `doc_id=32183a680cf1`, `14.13 ms`, `992` chars).
   - **File-picker dialog:** User reported both worked; file-picker upload was confirmed earlier on the pre-restart server (`doc_id=a7bd2e13b2d9`, Edge screenshot). Only one `POST /api/upload` was logged on the restarted server instance (`doc_id=32183a680cf1`).
   - **Automated Chrome DevTools `upload_file` (`#pdf-input`):** **Blocked** by MCP workspace-root policy (`Access denied` outside configured roots). Not bypassed.
2. **Mixed answered + unanswerable questions (`partial_hours_wifi`):** **Known tradeoff** — strict abstention prompt eliminates unsupported `[Page N]` tags on pure unanswerable questions, but caused `qwen2.5:3b` to abstain on the entire mixed question.
3. **Long filename wrapping:** Minor cosmetic wrap (`campus_innovation_centre_samp` / `le_regenerated.pdf`) in the Loaded Documents card; no horizontal overflow.
4. **Retrieval limitations:** Uses pure-Python **TF-IDF lexical matching**, not dense vector embeddings or a vector DB. Because the 3-page sample PDF has only 3 chunks and `top_k=3`, all 3 pages are retrieved on every query. Paraphrased zero-overlap questions were not benchmarked.
5. **Untested PDF edge cases:** Larger multi-page PDFs (>3 chunks, overlapping chunk splits), scanned/image-only PDFs, encrypted PDFs, >20 MB upload rejection, and stopping Ollama to test the live UI offline / HTTP `503` banner.
6. **Cold-start latency:** First query after Ollama loads/reloads `qwen2.5:3b` takes ~`7.9–10.1 s` (~`6.0–7.7 s` model load). Warm queries run ~`1.3–2.8 s`.
7. **Out of scope for this prototype:** No LLM firewall proxy, no baseline-vs-protected comparison, no injection/PII tests, no ASR/BRR/p95 metrics, no Git repo, no public hosting, no deck/pitch video.
