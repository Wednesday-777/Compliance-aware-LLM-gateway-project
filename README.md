# Compliance-Aware LLM Gateway

I built this to learn how to put guardrails around LLM calls. I wanted to see how far simple, explainable rules (regex and a weighted score) get us before reaching for ML, and what a privacy-friendly audit trail should and shouldn't store.

# Live demo

- Dashboard (try it, no setup needed): `<https://compliance-aware-llm-gateway-project-5mrjjbplldeezd5xhaivw4.streamlit.app/>`
- API docs: `<https://compliance-aware-llm-gateway-project.onrender.com/>`

> It is hosted on free tiers. The first request after a quiet period can take about a minute while the server wakes up, and the audit log resets whenever the server restarts.


## Why this exists

There are times when teams that call third-party LLM APIs often paste customer text straight into prompts. If that text contains an Aadhaar number or a card number, personal data has just been sent to an outside provider. This gateway puts one controlled checkpoint in front of the model, so that decision is made by policy and recorded, not left to each developer. It is motivated by data-protection obligations such as India's DPDP Act. It is a portfolio project and does not by itself make a system legally compliant.

## Features

- **PII detection and redaction:** Aadhaar, PAN, Indian mobile numbers, email addresses and credit card numbers (Luhn-validated to reduce false positives). Each type can be set to `redact`, `block` or `allow`.
- **Prompt-injection detection:** weighted rules with Unicode and zero-width-character normalisation. Threshold and action (`block` or `flag`) are configurable.
- **Policy as config:** behaviour lives in `policy.yaml`, validated at startup. A typo in a rule stops the server instead of being silently ignored.
- **Authentication and roles:** bearer API keys with `client` and `admin` roles. Only SHA-256 hashes of keys are stored.
- **Rate limiting:** per-key sliding window with a `Retry-After` header on HTTP 429.
- **Privacy-preserving audit log:** SQLite records outcome, PII *types* found, injection score, latency and client name. It never stores prompts, replies or PII values, and a test enforces that.
- **Dashboard:** Streamlit app with outcome, PII-type and client charts, a filterable event table, and a "try it" panel.
- **Provider-independent:** works with any OpenAI-compatible endpoint (here, Groq's free tier has been used).



## Run it locally

```bash
python -m venv venv
venv\Scripts\activate            
pip install -r requirements-dev.txt
```

**Create a `.env` file:**

```
LLM_API_KEY=your_provider_key
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_MODEL=a_chat_model_id
```

Create API keys, add the printed entries to `api_keys.yaml` (see `api_keys.example.yaml`), then start the server:

```bash
python -m scripts.create_key admin admin
python -m scripts.create_key demo-client client
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/docs, click **Authorize** and paste a key. To run the dashboard in a second terminal:

```bash
pip install -r dashboard/requirements.txt
streamlit run dashboard/app.py
```

### Docker

```bash
docker build -t llm-gateway .
docker run --rm -p 8000:8000 --env-file .env -v "$(pwd)/api_keys.yaml:/app/api_keys.yaml:ro" llm-gateway
```

## Tests

```bash
python -m pytest -v
```

> 52 automated tests cover the PII detectors, injection rules, policy validation, authentication, rate limiting and the audit log. 


## limitations

- PII detection is pattern-based. It does not catch names, addresses or free-text identifiers, and Aadhaar numbers are matched by format only, without the checksum.
- Injection detection is rule-based. It catches common phrasings and can be evaded by creative rewording, and it can block harmless text that resembles an attack. It is one layer of defence, not a guarantee.
- The rate limiter is in memory, so it resets on restart and is not shared across several server instances.
- The audit log is a local SQLite file. On free hosting it is wiped when the server restarts or redeploys.
- Unauthorised attempts are logged too, so an attacker could grow the log by sending bad keys.
- The dashboard combines the public demo panel and the admin audit views in one app. The admin views need an admin key, but a production setup would split them into separate apps with separate credentials (see Future work).

## Future work

- NER-based PII detection (for example Microsoft Presidio) alongside the regex layer
- Aadhaar checksum validation
- An LLM-based injection classifier as a second layer
- Reversible redaction, so replies can restore the user's real values without the model ever seeing them
- Postgres for durable audit logs, and Redis for shared rate limiting
- Per-IP limits on failed authentication attempts
- A separate admin console for audit data, as its own app with its own login, so the public demo exposes only the "try it" panel. Pair it with a read-only `viewer` role so that no dashboard ever needs to hold an admin key
- A small labelled evaluation set reporting precision and recall for each detector

## Project structure

```
app/
  main.py        FastAPI app and endpoints
  pipeline.py    per-message decision logic
  pii.py         PII detection and redaction
  injection.py   prompt-injection rules
  policy.py      policy loading and validation
  auth.py        API keys, roles, rate limiter
  audit.py       privacy-preserving audit log
  llm_client.py  OpenAI-compatible client
dashboard/       Streamlit dashboard
scripts/         key generator, demo data, key export
tests/           unit and end-to-end tests
policy.yaml      gateway rules
Dockerfile
```

## Tech stack

Python 3.11, FastAPI, Pydantic, SQLite, PyYAML, Streamlit, pytest, Docker, GitHub Actions, Render.
