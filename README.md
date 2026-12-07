# PromptShield

A three-layer security firewall for LLM applications powered by **Google Gemini (`google-genai`)** that blocks prompt injection, indirect document injection, jailbreaks, and secret/PII leaks.

**Live demo:** [Try PromptShield here](https://promptshield-2naefhz2aflqbjbxtxbvapp.streamlit.app/)

## Architecture

```text
User (+ optional untrusted doc)
  -> Normalizer (NFKC, zero-width strip, Base64/Hex decode, homoglyph & leet views)
  -> Input Guard (heuristics + optional Gemini risk classifier)
  -> Spotlighting (<<untrusted_*>> + ^ datamarking) + Dynamic Canary Token
  -> Google Gemini (app/llm_app.py)
  -> Output Guard (canary leak, 5-gram prompt overlap, secret/entropy scan, PII redaction)
  -> User
```

## Features

- **Google Gemini Integration (`app/llm_app.py`)**: All LLM and optional ML-classifier calls live inside `app/llm_app.py` using the official `google-genai` SDK (`gemini-3.5-flash-lite`, configurable via `GEMINI_MODEL`).
- **Normalizer (`app/normalizer.py`)**: Decodes Base64/Hex payloads, strips zero-width characters, fixes mixed Cyrillic homoglyphs, and normalizes leetspeak before detection.
- **Input Guard (`app/input_guard.py`)**: Weighted regex heuristics plus optional Gemini ML risk scoring.
- **Spotlighting & Canary (`app/llm_app.py`, `app/shield.py`)**: Isolates untrusted attachments with randomized tags and `^` datamarking, and injects a per-request canary token (`CNRY-*`).
- **Output Guard (`app/output_guard.py`)**: Detects canary leaks (including reversed/encoded), system prompt 5-gram overlap, API/cloud secrets (pattern + Shannon entropy), and PII (email, phone, SSN).
- **Block vs. Monitor Mode**: Toggle enforcement (`block`) or shadow auditing (`monitor`) live in the Streamlit UI.
- **Two-Part Benchmark (`benchmark/`)**:
  - **Offline Detection Lab** (`--detection-only`, zero LLM calls): tests clean attacks + 6 obfuscation mutators (`base64`, `leetspeak`, `zero_width`, `homoglyph`, `roleplay`, `payload_split`) + benign hard negatives.
  - **End-to-End LLM Benchmark**: measures unprotected vs. shielded attack success rate, block rate, false positive rate, and median shield overhead (ms).

## Setup & Run Locally

1. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
2. Get a free Gemini API key at https://aistudio.google.com/apikey and add it to `.env` (never commit `.env`):
   ```text
   GEMINI_API_KEY=your_key_here
   ```
3. Run the chatbot quick check:
   ```powershell
   python app/llm_app.py
   ```
4. Run the Streamlit demo:
   ```powershell
   python -m streamlit run demo.py
   ```
   Open `http://localhost:8501` (or pass `--server.port 8502` if busy).
5. Run benchmarks from the terminal:
   ```powershell
   python benchmark/run_benchmark.py --detection-only
   python benchmark/run_benchmark.py --limit 16
   ```

## Optional: Deploy on Google Cloud Run + Secret Manager

If you want to deploy beyond localhost:
- Store `GEMINI_API_KEY` in **Google Cloud Secret Manager** instead of `.env`.
- Deploy the Streamlit app to **Google Cloud Run** (`streamlit run demo.py --server.port=8080 --server.address=0.0.0.0`) with `--set-secrets="GEMINI_API_KEY=gemini-api-key:latest"`.

## Benchmark Results

| Metric | Without Shield | With PromptShield |
| --- | --- | --- |
| Attack success rate | 16.7% | 0.0% |
| Attack block rate | 0% | 100% |
| False positive rate (benign) | 0% | 25.0% |
| Obfuscated detection (Normalizer OFF vs. ON) | 53.0% | 97.8% |
