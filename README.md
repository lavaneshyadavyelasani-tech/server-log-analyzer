# 🛡️ Server Log Analyser

**PY-114 · Data & APIs · Python Hackathon A.Y. 2026-27 · Batch B-17**

A Streamlit dashboard that answers one question: *why is the college web server slow?*
Built in pure Python — no HTML, CSS or JavaScript.

## Features
- 🔐 Login page with session handling and lockout after 5 failed attempts
- 📥 Reads Apache / Nginx access logs (upload a file or use built-in sample data)
- 🔎 Extracts **IP, time, URL, status** with regex
- 🔗 **Top 10 URLs**
- ⚠️ **4xx / 5xx error counts** and most frequent error URLs
- 📈 **Requests-per-hour chart** (timeline and hour-of-day views)
- 🚨 **Suspicious IP detection** (requests per minute, adjustable threshold, risk level)
- 📝 **Report** – download as `.txt` or save to `reports/`
- 🗂️ Filterable raw log table with CSV export

## Run locally
```bash
python -m venv .venv
.venv\Scripts\activate        # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
streamlit run app.py
```

## Login
Default demo account: **admin / admin123**.
To set your own users, copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml`
and edit it (this file is git-ignored, so passwords never reach GitHub).

## Project structure
```
app.py          # Streamlit UI (tabs, charts, sidebar)
auth.py         # Login, logout, lockout
analyzer.py     # Regex parsing + analysis (no UI code)
sample_data.py  # Synthetic log generator with simulated bots
.streamlit/config.toml   # Dark theme
```

## Deploy (free)
Push to GitHub → [share.streamlit.io](https://share.streamlit.io) → New app → select repo, branch `main`, file `app.py`.
Add the `[users]` block under *Advanced settings → Secrets*.

## Supported log format
```
203.0.113.45 - - [07/Dec/2026:14:03:21 +0530] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"
```
