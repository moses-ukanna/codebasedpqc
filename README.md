# McEliece Lab (web version)

Break a real post-quantum McEliece cryptosystem with your own Python code, in the browser.
Python runs locally in each visitor's browser through Pyodide, so there is no server code,
no server cost, and student code never runs on the server.

## Deploy to Vercel

**Option A: GitHub (recommended)**
1. Create a new GitHub repository and upload everything in this folder (keep the folder structure, including `vercel.json`).
2. In Vercel: **Add New… > Project > Import** the repository.
3. Framework preset: **Other**. Leave Build Command and Output Directory empty. Click **Deploy**.

**Option B: Vercel CLI**
```bash
npm i -g vercel
cd mceliece-lab-web
vercel --prod
```

`vercel.json` is required: it sends the security headers that let the oracle scenario and the Stop
button work (cross-origin isolation). If the page shows a yellow warning, those headers are missing.

## Test locally
```bash
python serve.py        # then open http://localhost:8000
```

## Files
| Path | What |
|---|---|
| `index.html`, `style.css`, `app.js` | the web page |
| `workers/host.js` | Python runtime that creates challenges, holds the secret key, answers the oracle |
| `workers/student.js` | separate Python runtime that runs the student's attack code |
| `py/mceliece_lab.py` | the cryptosystem (same as the command-line lab) |
| `py/weblab.py` | glue between the page and Python |
| `py/template.py` | the starter attack shown in the editor |
| `pyodide/`, `vendor/` | self-hosted Pyodide and CodeMirror (see THIRD_PARTY.md) |
