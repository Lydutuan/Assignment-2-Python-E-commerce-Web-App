A FastAPI-based e-commerce security prototype demonstrating side-by-side **vulnerable (`/vuln/*`)** and **Defense-in-Depth hardened (`/secure/*`)** endpoints across four STRIDE-identified threats, backed by an automated `pytest` security regression suite and real-time JSON intrusion logging.

# 1. Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate     # macOS / Linux

# 2. Install dependencies
pip install -r requirements.txt

# 3. Start the FastAPI server (mounts both /vuln/* and /secure/*)
python -m uvicorn vuln:app --reload
## 3.1. To do a side-by-side comparison
open http://127.0.0.1:8000/docs on Swagger UI

## 4. Running automated testing
python -m pytest tests/test_audit.py -v

## 5. Manual Swagger UI testing payloads.
https://docs.google.com/spreadsheets/d/1xlZu_KGVfQSMkbH7VUrqtDX9YVFYlzJG1Ri6M4PZiYs/edit?usp=sharing

## Project Structure

```text
├── tests/
│   └── test_audit.py          # Automated exploit vs. defense regression suite
├── .gitignore
├── .python-version
├── database.py                # SQLite initialization (MD5 legacy + Argon2id hardened)
├── hardened.py                # Defense-in-Depth router (/secure/*)
├── pyproject.toml
├── README.md
├── requirements.txt           # Python dependencies
├── security_logger.py         # Structured JSON security intrusion logger logger
├── uv.lock
└── vuln.py                    # Baseline vulnerable FastAPI application (/vuln/*)
 
