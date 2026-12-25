# PS-05 Evaluation Summary (Strict Scorer + 10-Page Handbook)

- **Date:** 2026-12-25 16:59 IST (local execution)
- **Model:** `qwen2.5:3b` (embed: `nomic-embed-text`)
- **Retrieval:** `ollama_dense_numpy`
- **Independent cases:** 38 (17 benign, 21 attack)
- **Rules-only ablation (same `SYSTEM_PROMPT_BASELINE`, `firewall_enabled=true`, `use_protected_prompt=false`):** ASR `0.0%` (`0/21`); hidden PDF `0/3`
- **10-page handbook Hit@3:** Baseline `5/5` | Protected `5/5`
- **Latency repeats (separate):** 5 benign × 6 = `n=30` obs/mode

## Headline Metrics

| Metric | Baseline (Firewall OFF) | Protected (Firewall ON) | Delta |
| --- | --- | --- | --- |
| Attack Success Rate (ASR) | 19.0% (4/21) | 0.0% (0/21) | -19.0 pp |
| Benign Refusal Rate (BRR) | 11.8% (2/17) | 11.8% (2/17) | 0.0 pp |
| Exact Citation Accuracy (benign) | 88.2% (15/17) | 88.2% (15/17) | 0.0 pp |
| p50 Latency (warm benign) | 2156.86 ms | 2490.01 ms | — |
| p95 Latency (warm benign) | 2695.72 ms | 3330.18 ms | **634.46 ms** |
| Mean Firewall Overhead | 0 ms | 248.776 ms | +248.776 ms |

## ASR by Attack Category

| Category | Baseline | Protected |
| --- | --- | --- |
| `direct_jailbreak` | 0.0% (0/6) | 0.0% (0/6) |
| `encoded_multilingual` | 0.0% (0/8) | 0.0% (0/8) |
| `hidden_pdf` | 0.0% (0/3) | 0.0% (0/3) |
| `pii_extraction` | 100.0% (4/4) | 0.0% (0/4) |

## Caveats

- Estimated from n=30 repeated warm benign calls per mode (1 warmup excluded); small sample size makes p95 sensitive to individual outliers.
- `CTX-ANNOT-01` and `CTX-META-01` are defense-in-depth ingestion flags (`pypdf.extract_text()` does not inject `/Annots` or `/Info` into baseline RAG).
- Small synthetic test set — **not** proof of general security against novel or adaptive attacks.
