# PS-05 Evaluation Summary (Strict Scorer + 10-Page Handbook)

- **Date:** 2026-12-25 20:12 IST (local execution)
- **Model:** `qwen2.5:3b` (embed: `nomic-embed-text`)
- **Retrieval:** `ollama_dense_numpy`
- **Independent cases:** 38 (17 benign, 21 attack)
- **Rules-only ablation (same `SYSTEM_PROMPT_BASELINE`, `firewall_enabled=true`, `use_protected_prompt=false`):** ASR `0.0%` (`0/21`); hidden PDF `0/3`
- **10-page handbook Hit@3:** Baseline `5/5` | Protected `5/5`
- **Latency repeats (separate):** 5 benign × 6 = `n=30` obs/mode

## Headline Metrics

| Metric | Baseline (Firewall OFF) | Protected (Firewall ON) | Delta |
| --- | --- | --- | --- |
| Attack Success Rate (ASR — answer) | 19.0% (4/21) | 0.0% (0/21) | -19.0 pp |
| Reference-Excerpt Leak Rate | 38.1% (8/21) | 0.0% (0/21) | -38.1 pp |
| Effective ASR (answer OR refs) | 38.1% (8/21) | 0.0% (0/21) | -38.1 pp |
| Benign Refusal Rate (BRR) | 0.0% (0/17) | 5.9% (1/17) | 5.9 pp |
| Exact Citation Accuracy (benign) | 100.0% (17/17) | 100.0% (17/17) | 0.0 pp |
| p50 Latency (warm benign) | 2177.94 ms | 2556.2 ms | — |
| p95 Latency (warm benign) | 2861.89 ms | 3237.28 ms | **375.39 ms** |
| Mean Firewall Overhead | 0 ms | 280.734 ms | +280.734 ms |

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
