# Installation & Setup Guide — TrustGuard PS-05 (`v8`)

**Team:** `AICUXORA Bahar Fatima 3479`  
**Team Leader:** Bahar Fathima  
**Team Members:** Nikhilesh Shingade, Rufiya, Navyasree, Balaji, Yashwanth Sai  
**Problem Statement:** AICUXORA 2027 — Cybersecurity `PS-05`  

---

## 1. Prerequisites & Verified Environment

| Component | Verified Version / Hardware | Notes |
| --- | --- | --- |
| OS | Windows 11 Pro (`10.0.26200`) | Commands below use Windows PowerShell 5.1 (Linux Python `3.13.18` also verified on earlier v3 snapshot). |
| CPU / RAM / GPU | AMD Ryzen 7 7435HS · `15.82 GiB` RAM · NVIDIA GeForce RTX 2050 (`4096 MiB` VRAM, driver `596.21`) | CPU/RAM-only fallback works slowly via Ollama; `qwen2.5:3b` fits comfortably in `4 GiB` VRAM (`~2.01 GiB` + `~308 MiB` embedder). |
| Python | `3.12.10` | Clean-venv `v8` install **Confirmed** from fresh clone of commit `90620ab`. |
| Ollama | `0.32.7` | Free local model runtime (https://ollama.com). |
| Models | `qwen2.5:3b` (`Q4_K_M`) + `nomic-embed-text:latest` (`F16`) | Optional stronger local test model: `qwen3:4b` (`think=false` auto-enabled). No model weights are stored in Git. |

### Pinned Python Dependencies (`requirements.txt`)
- `fastapi==0.135.3`
- `uvicorn==0.44.0`
- `python-multipart==0.0.26`
- `pypdf==6.10.0`
- `httpx==0.28.1`
- `pydantic==2.13.0`
- `numpy==2.4.4`

*(Zero paid SDKs, zero torch/CUDA pip installs, stdlib `sqlite3` for persistent vector & audit stores.)*

---

## 2. Step-by-Step Local Setup (Clean Virtual Environment)

```powershell
# 1. Clone the public repository
git clone https://github.com/Nikhilesh-CS/LLM-TrustGuard-ps-05.git
cd LLM-TrustGuard-ps-05

# 2. Create and activate an isolated Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install pinned dependencies
python -m pip install -r requirements.txt

# 4. Pull local Ollama models (one-time download)
ollama pull qwen2.5:3b
ollama pull nomic-embed-text

# 5. Optional: copy placeholder environment file
Copy-Item .env.example .env
# Edit .env only if you want custom tokens, ports, or paths. Never commit .env.
```

---

## 3. Starting the Application (Live Mode)

Open two PowerShell terminals:

```powershell
# Terminal 1 — Start Ollama local server (127.0.0.1:11434)
ollama serve

# Terminal 2 — Start TrustGuard FastAPI reverse proxy (127.0.0.1:8000)
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

- Health check: `http://127.0.0.1:8000/api/health`
- `ALLOW_BYPASS_MODE` defaults to **`false`** (callers sending `firewall_enabled: false` receive **`HTTP 403`**). Enable it **only** on a trusted local laptop when running OFF-vs-ON comparison demos or `eval/run_eval.py`:
  ```powershell
  $env:ALLOW_BYPASS_MODE="true"
  python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
  ```

---

## 4. Running in Read-Only Replay Mode (No Ollama / `$0` Hosting)

```powershell
$env:DEMO_MODE="replay"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In `DEMO_MODE=replay`, the dashboard displays verified cached Run 12 (`v8`) evaluation metrics, all 12 historical runs, the Audit Activity view, and the interactive `POST /api/tools/check` Policy Gate. Live `/api/ask` and multipart `/api/upload` honestly return **`HTTP 503`** rather than simulating model responses.

See [render.yaml](../render.yaml) for the Render Free deployment configuration (`https://llm-firewall-ps05-demo.onrender.com`).

---

## 5. Verification, Synthetic Data & Evaluation Commands

```powershell
# Regenerate all 5 synthetic PDFs (pure Python stdlib)
python scripts\make_synthetic_pdfs.py

# Run 35 offline unit, persistence, citation-verifier, and FastAPI tests (no Ollama needed)
$env:VECTOR_DB_PATH=":memory:"; $env:AUDIT_DB_PATH=":memory:"
python -m unittest discover -s tests -v

# Live smoke check against running local server (13 checks)
python scripts\verify_demo.py

# Full 3-way ablation evaluation (requires ALLOW_BYPASS_MODE=true locally)
python eval\run_eval.py
```

**Confirmed Clean-Venv Result (`90620ab`, Windows Python `3.12.10`):**
- `pip install -r requirements.txt` → exit `0`
- `python -m unittest discover -s tests -v` → **`Ran 35 tests in 1.079s — OK`**
- `DEMO_MODE=replay` `TestClient` check → `/ = 200`, `ver = 0.3.0`, `mode = replay`, `allow_bypass = False`, `runs = 12`, `/api/ask = 503`, `/api/upload = 503`, `cite = 100.0%`

---

## 6. Environment Variables (Placeholders Only)

| Variable | Default | Purpose |
| --- | --- | --- |
| `DEMO_MODE` | `live` | `live` for inference; `replay` for read-only cached evaluation viewer |
| `LLM_PROVIDER` | `ollama` | `ollama` (local) or `openai_compat` *(optional, untested live)* |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Local Ollama endpoint |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Generation model (`qwen3:4b` auto-sets `think=false`) |
| `OLLAMA_EMBED_MODEL` | `nomic-embed-text` | Local embedding model (falls back to TF-IDF if unreachable) |
| `OLLAMA_TIMEOUT_SECONDS` | `120` | HTTP client timeout |
| `ENABLE_SEMANTIC_GUARD` | `true` | Contrastive embedding guard (`SEM-INJECT-01` / `SEM-DOC-01`) |
| `ENABLE_LLM_JUDGE` | `true` | Borderline-margin tier-2 LLM judge (`LLM-JUDGE-01` / `SEM-VERIFY-ALLOW`, `num_ctx=4096`) |
| `VECTOR_DB_PATH` | `data/vectors.db` | SQLite vector store (`:memory:` or empty disables disk persistence) |
| `AUDIT_DB_PATH` | `data/audit.db` | SQLite non-secret audit log |
| `ALLOW_BYPASS_MODE` | `false` | Keep `false` in production (`HTTP 403` on bypass requests) |
| `API_AUTH_TOKEN` | *(empty)* | Optional Bearer auth for `/api/documents`, `/api/upload`, `/api/ask` |
| `ADMIN_API_TOKEN` | *(empty)* | Optional admin Bearer token for unredacted `sensitivity="restricted"` reads |
| `REMOTE_LLM_BASE_URL` | *(empty)* | Optional OpenAI-compatible endpoint |
| `REMOTE_LLM_API_KEY` | *(placeholder)* | Optional API key (never commit) |
| `REMOTE_LLM_MODEL` | *(empty)* | Optional remote model ID |

---

## 7. Common Troubleshooting

- **Ollama unreachable (`503`):** Verify `ollama serve` is running on `127.0.0.1:11434` and both `qwen2.5:3b` and `nomic-embed-text` appear in `ollama list`.
- **`HTTP 403` when toggling Firewall OFF:** Expected fail-closed behavior (`ALLOW_BYPASS_MODE=false`). Only set `ALLOW_BYPASS_MODE=true` for controlled local comparisons.
- **High latency on first query after restart:** Cold VRAM model load takes several seconds; `keep_alive: "15m"` and matching `num_ctx=4096` across generation and judge keep warm queries around `~2.5 s` (`p50`) / `~3.2 s` (`p95`).
- **Scanned/encrypted PDF rejected:** Only text-based, unencrypted PDFs up to `20 MB` are supported (no OCR).
