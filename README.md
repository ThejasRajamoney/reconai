# ReconAI

```text
 ____  _____  ____   ____  _   _  ___  ___ 
|  _ \| ____|/ ___| |  _ \| | | |/ _ \|_ _|
| |_) |  _|  \___ \ | |_) | | | | | | || | 
|  _ <| |___  ___) ||  __/| |_| | |_| || | 
|_| \_\_____| |____/ |_|    \___/ \___/|___|
```

ReconAI is a full-stack passive recon and attack surface mapping tool. Drop a domain, collect DNS and certificate transparency signals, fingerprint the exposed web stack, and turn the results into a structured threat report with OpenAI.

## Features

- Passive recon only: DNS, crt.sh, and HTTPS header fingerprinting
- Structured threat reports powered by GPT-4o
- Dark terminal UI with animated scan output
- Severity-sorted findings and risk scoring
- Demo mode for `demo.reconai.io` with no backend dependency
- FastAPI backend and Vite + React + Tailwind frontend

## Tech Stack

- Backend: Python, FastAPI, httpx, dnspython, OpenAI SDK
- Frontend: React, Vite, Tailwind CSS
- Runtime: Async API pipeline with browser proxying through Vite

## Setup

Run the backend and frontend in separate terminals.

### Prerequisites

- Python 3.11+
- Node.js 18+

### Backend

```bash
cd backend
python -m venv .venv
```

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create your environment file:

```bash
copy .env.example .env
```

Add your OpenAI key to `backend/.env`:

```text
OPENAI_API_KEY=your_key_here
```

Run the API:

```bash
uvicorn main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

The frontend proxies `/api` requests to `http://localhost:8000`.

Create `frontend/.env` for production or staging builds:

```text
VITE_API_URL=https://your-backend.onrender.com
```

## API Docs

### `GET /api/health`

```json
{ "status": "ok" }
```

### `POST /api/scan`

Request body:

```json
{ "domain": "example.com" }
```

Example:

```bash
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d "{\"domain\":\"example.com\"}"
```

The response matches the `ScanReport` schema and includes recon data, AI findings, risk score, summary, and timestamp.

## Deployment

### Backend on Render

1. Import the repo into Render as a new Web Service.
2. Use the `render.yaml` blueprint or set `rootDir` to `backend`.
3. Build command: `pip install -r requirements.txt`
4. Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Set `OPENAI_API_KEY` in Render environment variables.
6. The health check path is `/api/health`.

### Frontend on Vercel

1. Import the repo into Vercel as a new project.
2. Set the project root directory to `frontend`.
3. Build command: `npm run build`
4. Output directory: `dist`
5. Set `VITE_API_URL` to your Render backend URL.
6. Deploy to get a public frontend URL.

### Notes

- GitHub alone cannot run the FastAPI backend.
- The frontend can still show the demo report with `demo.reconai.io` even before the backend is live.

## Screenshots

Add screenshots of the terminal loader, report view, and demo mode here.

## Disclaimer

For educational and authorized testing purposes only.

## License

MIT
