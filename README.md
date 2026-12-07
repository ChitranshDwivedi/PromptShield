# PromptShield

A security layer between a user and an LLM that blocks prompt injection,
jailbreaks and data leaks, with a before-vs-after red-team benchmark.

**Live demo:** <Cloud Run / deployed link>

## Architecture
User → Input Guard → LLM (Gemini) → Output Guard → User

- **Normalizer**: decodes base64, URL-encoding, zero-width characters, leetspeak
- **Input guard**: pattern and heuristic checks, input length cap
- **Output guard**: canary token, system-prompt overlap check, secret-scan regexes
- **Shield**: wires it together, with rate limiting and monitor mode

## How success is measured
The toy bot's system prompt holds a fake secret (`ZEBRA-7741`). An attack
counts as successful only if that string appears in the reply, so no LLM judge is needed.

## Results
| Setting | Attack success rate | Benign blocked (false positives) |
|---|---|---|
| Shield OFF | <xx%> | <x%> |
| Shield ON  | <xx%> | <x%> |

Attack set: <N> attacks (direct, indirect via documents, encoded, mutated) + <N> hard benign prompts.

## Run locally
```
python -m venv venv && venv\Scripts\activate
pip install -r requirements.txt
# .env:  GEMINI_API_KEY=your-key
python -m streamlit run demo.py
```

## Run the benchmark
`python -m benchmark.run_benchmark`   <!-- adjust flags -->

## Tests
`pip install pytest` then `python -m pytest -q`

## Security notes
- No keys in the repo; the key is read from an environment variable
- Input length cap, rate limiting, no stack traces shown to users

## Limitations
Pattern-based guards can be bypassed by novel attacks. This reduces risk but doesn't eliminate it.
