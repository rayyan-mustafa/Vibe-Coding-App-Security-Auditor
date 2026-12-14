# Vibe-Coding App Security Auditor (Launch-Readiness Auditor)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Next.js 14](https://img.shields.io/badge/Next.js-14-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![NumPy](https://img.shields.io/badge/NumPy-Pure%20ML-013243?style=for-the-badge&logo=numpy&logoColor=white)](https://numpy.org/)
[![Tests](https://img.shields.io/badge/Tests-543%20Passing-22C55E?style=for-the-badge&logo=pytest&logoColor=white)](https://docs.pytest.org/)

> Other tools hand you 100 findings. This one hands you the exact fix cards to close the route leaking your data before launch.

An attack-path graph and AI reasoning engine for Next.js + Supabase applications, flattened into plain-English fix cards (`The issue` -> `Your next step` -> `Retest the fix`) on `/audits/[id]`, with a visual AI inspector on `/audits/[id]/inspector`.

## How to Run on Localhost

Open **2 terminals** in the project root folder:

### 1. Python Backend (Port 8000)

Install dependencies (first time only):
```bash
pip install -e .
```

Start the FastAPI server (**Mac / Linux**):
```bash
SENSORS=dry_run uvicorn api.main:app --reload --port 8000
```

Start the FastAPI server (**Windows PowerShell**):
```powershell
$env:SENSORS="dry_run"; uvicorn api.main:app --reload --port 8000
```

### 2. Next.js Frontend (Port 3000)

```bash
cd web
npm install
npm run dev
```

Open **`http://localhost:3000`** in your browser.

Routes:
- `/` — Launch a scan (URL + optional GitHub repo)
- `/targets` — Manage targets and ownership verification
- `/audits/[id]` — Fix cards ordered by risk reduction per hour (`1–16h` budget selector, `Copy fix prompt`, `Open PR`, `Retest now`)
- `/audits/[id]/inspector` — Visual inspector: React Flow attack-path graph, search comparison, backward-chaining proof tree, K-Means sprints, and Linear Regression model card

## AI Engine (`engine/core/`)

| Lab | Technique | Module | Job in Product |
| :--- | :--- | :--- | :--- |
| 4 & 6 | BFS & A\* Search | `engine/core/search.py` | Shortest & cheapest attack path from internet to sensitive data |
| 10 | K-Means Clustering | `engine/core/kmeans.py` | Group findings into `k` fix sprints (`choose_k`) |
| 11 | Forward / Backward Chaining | `engine/core/chaining.py` | 34-rule (`R01`–`R34`) expert verdict (`BLOCK`/`WARN`/`PASS`) + proof tree |
| 12 | Linear Regression | `engine/core/linreg.py` | Predict fix time in hours (`y = w·x + b`, `R² = 0.95`) |

## Running Tests

```bash
pip install -e ".[dev]"
python3 -m pytest -q
```
