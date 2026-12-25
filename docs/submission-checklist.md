# Final Submission Checklist — AICUXORA 2027 (Cybersecurity PS-05)

Update each status strictly after direct verification (**Confirmed**, **Unverified**, or **Blocked**).

| # | Requirement | Status | Evidence / Notes |
| --- | --- | --- | --- |
| 1 | Public GitHub repository opens without login | **Confirmed** | Verified unauthenticated HTTP `200` on https://github.com/Nikhilesh-CS/LLM-TrustGuard-ps-05 and raw `README.md` (`63` clean files, `0` `.env`/`.db`/`.zip`/packet). |
| 2 | README setup instructions tested in clean environment | **Confirmed** (Linux Py `3.13.18` on v3 by judge; Windows clean-venv & v5 re-run **Unverified**) | Independent judge installed `requirements.txt` in a fresh Linux Python `3.13.18` venv and passed `16/16` v3 tests + live UI/fallback/503. Re-test v5 on clean venv before final judging. |
| 3 | Public demo link opens and advertised workflow works | **Blocked** | `render.yaml` prepared for Option H1 (`DEMO_MODE=replay`, `$0` Render Free); not deployed yet (needs approval). |
| 4 | Architecture diagram matches implementation | **Confirmed** | [docs/architecture.md](architecture.md) mirrors actual v6 `app/` modules (`audit_store.py`, `session_guard.py`, `tool_guard.py`, SQLite `vectors.db` + `audit.db`). |
| 5 | Technical deck within stated limit (`<= 10` slides) | **Confirmed** (draft) | [pitch/deck.md](../pitch/deck.md) has exactly 10 slides; export to PDF/PPTX and replace `[TBD]` URLs after publish/deploy. |
| 6 | Three-minute pitch video ready & follows official rules | **Optional / Skipped** | User confirmed video is optional; existing `pitch/assets/ps05_firewall_demo_chrome.mp4` is an **archived Run 2 recording** (`2026-12-25 00:14 IST`, not v6). [pitch/script-3min.md](../pitch/script-3min.md) remains available if needed. |
| 7 | Results in README, deck, and video agree | **Confirmed** (README & deck; video optional) | README, [pitch/deck.md](../pitch/deck.md), and [pitch/script-3min.md](../pitch/script-3min.md) match `eval/results/eval_latest.json` Run 9 (`9` runs; `0/21` own synthetic cases; `n=30` `+634.46 ms p95`, `248.78 ms` FW mean; `blind_probes_v6.json` `12/12` PII, `0/6` FP, `6/7` PDF, `5/5` unseen langs). Archived Run 2 `.mp4` is explicitly labeled non-v6. |
| 8 | Public files contain no credentials or personal data | **Confirmed** | Full secret/PII scan across v5 zip (`58` files) and `SUBMISSION_REVIEW_PACKET.md`: **`0` non-synthetic secret hits** (only public AWS docs placeholder `wJalrXUtnFEMI` in synthetic tests/probes; fictional `data/synthetic/` PDFs). |
| 9 | Correct track and problem ID selected (`AICUXORA 2027`, `Cybersecurity PS-05`) | **Unverified** | Confirm directly on the official submission portal. |
| 10 | Submission deadline and time zone confirmed | **Unverified** | Confirm directly on the official submission portal. |
