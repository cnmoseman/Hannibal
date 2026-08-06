---
name: gophish
description: Use this skill whenever a task involves running a phishing campaign, social-engineering email simulation, credential-harvesting landing pages, sending simulated phishing emails, tracking who opened/clicked/submitted, cloning a login page to capture credentials, security-awareness testing, or any use of gophish. Trigger on phrases like "set up a phishing campaign", "send phishing emails", "clone this login page", "track who clicks", "phishing simulation", "harvest credentials", "social engineering test", "spear-phishing exercise", or any mention of gophish/go-phish directly — even if the user doesn't name gophish explicitly but the task is email phishing or credential capture against authorized targets.
---

# Gophish

## What It Is

Gophish is an open-source phishing framework: a single Go binary that runs an admin server (web UI + REST API) and a separate phishing server that sends templated emails, hosts cloned landing pages, and tracks per-recipient opens, clicks, and credential submissions in real time.

**Check installed:** `gophish --version` (or `ls ./gophish` in the install dir — it is commonly run as `./gophish` from its own folder)
**No root required** to run, but binding the phishing listener to privileged ports (80/443) needs root or a `CAP_NET_BIND_SERVICE` capability. The admin UI defaults to port 3333 and the phishing server to 80.

---

## How It Works

1. **Start the binary** — `./gophish` reads `config.json`, starts the admin server (default `https://127.0.0.1:3333`) and the phishing server (default `http://0.0.0.0:80`).
2. **First-run credentials** — on first launch Gophish prints an auto-generated admin password to the console (older builds used `admin`/`gophish`). Log in and change it immediately.
3. **Build the pieces** — in the UI or via REST API you create: a **Sending Profile** (SMTP relay), an **Email Template**, a **Landing Page** (can clone a real site and capture credentials), and a **User Group** (target recipients).
4. **Launch a Campaign** — ties those pieces together, optionally scheduled. Gophish injects a tracking pixel + unique per-recipient URL.
5. **Track results** — the dashboard and `/api/campaigns/:id/results` report Email Sent → Opened → Clicked → Submitted Data → Reported, per recipient.

**Default behavior** (`./gophish` with stock `config.json`): admin UI on `https://127.0.0.1:3333` (self-signed TLS), phishing server on `http://0.0.0.0:80`. Nothing is sent until you create and launch a campaign.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — start the server with `./gophish &` (backgrounded) from the install directory, then drive everything else through the **REST API** with an API key (`Authorization: Bearer <key>` header, found under Settings in the UI). The API is the agent-friendly surface — the UI is for humans.
- **Privileges:** none for ports >1024; root/capability needed to bind 80/443. Edit `config.json` to change `admin_server.listen_url` / `phish_server.listen_url`.
- **Timeouts:** server startup ~2–5s; API calls are sub-second. A campaign itself runs indefinitely until you stop it — poll `/api/campaigns/:id/results` rather than blocking.
- **Exit codes:** the server is long-running; a non-zero exit at startup usually means a port conflict, bad `config.json`, or TLS cert problem (check stdout/stderr).
- **Nothing-found vs failure:** a campaign with zero opens/clicks is a legitimate result, not an error — recipients simply did not engage. Distinguish from an SMTP failure: check each result's `status`/`send_date` and the campaign's error field; a Sending Profile that fails auth shows send errors.
- **Cleanup:** Gophish persists everything in a local SQLite DB (`gophish.db` in the install dir). Delete campaigns/groups via API or remove `gophish.db` for a clean slate. Stop the backgrounded process (`kill %1` / `pkill gophish`). It leaves the tracking URLs and any hosted landing pages live until the server stops.
- **Chain output to:** captured credentials from submitted landing pages feed into hydra (validate creds against live services), evilginx/responder workflows, or manual access attempts. Recipient/target lists can come from theHarvester, hunter.io, or amass-discovered hosts.

---

## Decision Tree — Pick Your Command

| Goal | Command / API |
|------|---------------|
| Start the server | `./gophish &` (then read console for admin password) |
| Run on non-default ports | edit `config.json` `listen_url` fields before start |
| Get an API key | UI → Settings (or read from `gophish.db` users) |
| List campaigns | `GET /api/campaigns/?api_key=<key>` |
| Create a sending profile (SMTP) | `POST /api/smtp/` |
| Create an email template | `POST /api/templates/` |
| Create a landing page (clone + capture) | `POST /api/pages/` |
| Create a target group | `POST /api/groups/` |
| Launch a campaign | `POST /api/campaigns/` |
| Poll results | `GET /api/campaigns/:id/results` |
| Stop / delete a campaign | `DELETE /api/campaigns/:id` |

---

## config.json — Server Configuration

Gophish is configured by a `config.json` in its working directory (read at startup). Key fields:

| Field | Purpose |
|-------|---------|
| `admin_server.listen_url` | Address/port for the admin UI + API (default `127.0.0.1:3333`) |
| `admin_server.use_tls` | Whether the admin UI uses TLS (default true, self-signed) |
| `admin_server.cert_path` / `key_path` | TLS cert/key for the admin UI |
| `phish_server.listen_url` | Address/port serving phishing emails' links + landing pages (default `0.0.0.0:80`) |
| `phish_server.use_tls` | Serve landing pages over HTTPS (set a real cert for convincing pages) |
| `db_name` | DB driver (`sqlite3` by default) |
| `db_path` | Path to the SQLite DB file (`gophish.db`) |
| `contact_address` | Address shown on the "report phishing" notice |

> The config is JSON, not YAML — quote keys and values, no trailing commas. Confirm exact field names against the `config.json` shipped with your build.

---

## REST API — Core Objects

The admin server exposes a REST API; authenticate with the API key (query param `?api_key=` or `Authorization: Bearer`). Objects mirror the UI workflow.

| Endpoint | Method(s) | Object |
|----------|-----------|--------|
| `/api/campaigns/` | GET, POST | Campaigns (launch + list) |
| `/api/campaigns/:id` | GET, DELETE | Single campaign / delete |
| `/api/campaigns/:id/results` | GET | Per-recipient tracking results |
| `/api/campaigns/:id/summary` | GET | Aggregate stats |
| `/api/groups/` | GET, POST | Target user groups |
| `/api/groups/:id` | GET, PUT, DELETE | Single group |
| `/api/templates/` | GET, POST | Email templates |
| `/api/pages/` | GET, POST | Landing pages |
| `/api/smtp/` | GET, POST | Sending profiles (SMTP relays) |
| `/api/import/site` | POST | Clone a live site into a landing page |
| `/api/import/email` | POST | Import a raw email into a template |

> Endpoint paths are stable across recent 0.x releases but confirm with the API docs (`/api/` or the project's `api` reference) for your version.

---

## Template Variables

Email templates and landing pages support Go-template placeholders that personalize each message and build the unique tracking URL.

| Variable | Expands to |
|----------|-----------|
| `{{.FirstName}}` | Recipient first name |
| `{{.LastName}}` | Recipient last name |
| `{{.Email}}` | Recipient email address |
| `{{.Position}}` | Recipient position/role |
| `{{.URL}}` | Per-recipient phishing link (carries the tracking token) |
| `{{.TrackingURL}}` | Tracking-pixel URL |
| `{{.RId}}` | Unique result ID for the recipient |
| `{{.BaseURL}}` | Base URL of the phishing server |
| `{{.From}}` | Sender address from the profile |

A template **must** include `{{.URL}}` (so recipients have a link to click) and typically the tracking pixel; the landing page's form should POST so Gophish can record "Submitted Data".

---

## Campaign Result Statuses

Polling `/api/campaigns/:id/results` returns a status per recipient — this is how the agent measures success.

| Status | Meaning |
|--------|---------|
| `Email Sent` | Message accepted by the SMTP relay |
| `Email Opened` | Tracking pixel loaded |
| `Clicked Link` | Recipient followed `{{.URL}}` |
| `Submitted Data` | Recipient entered data on the landing page (credentials captured) |
| `Email Reported` | Recipient reported the phish |
| `Error` | Send failed (SMTP/auth/relay issue) — a failure, not a result |

---

## Common Commands

```bash
# Start the server (background) and capture the auto-generated admin password
./gophish &                                   # read stdout for the printed password

# Run from its install directory if binary expects local templates/static
cd /opt/gophish && ./gophish &

# List campaigns via API (self-signed cert -> -k)
curl -k "https://127.0.0.1:3333/api/campaigns/?api_key=API_KEY"

# Create a target group
curl -k -X POST "https://127.0.0.1:3333/api/groups/?api_key=API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"Targets","targets":[{"email":"user@client.com","first_name":"Pat","last_name":"Doe"}]}'

# Clone a live login page into a landing page that captures credentials
curl -k -X POST "https://127.0.0.1:3333/api/import/site?api_key=API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://portal.client.com/login","include_resources":true}'

# Launch a campaign (references existing template/page/profile/group by name)
curl -k -X POST "https://127.0.0.1:3333/api/campaigns/?api_key=API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"Q2 Test","template":{"name":"Invoice"},"page":{"name":"Portal Login"},"smtp":{"name":"Relay"},"url":"http://phish.client.com","groups":[{"name":"Targets"}]}'

# Poll results to see opens/clicks/submitted data
curl -k "https://127.0.0.1:3333/api/campaigns/1/results?api_key=API_KEY"

# Stop the backgrounded server
pkill gophish
```

---

## Caveats

- **Phishing is only legal with explicit, written authorization** for the targeted organization and recipients. Unauthorized phishing or credential harvesting is a crime — keep the engagement's signed scope on hand.
- **You must supply your own SMTP relay** (Mailgun, SendGrid, SES, or a self-hosted server). Deliverability depends on SPF/DKIM/DMARC alignment for the sending domain.
- **Change the admin password immediately** — the first-run password is auto-generated (or `admin`/`gophish` on legacy builds); the admin UI is a high-value target itself.
- **Self-signed TLS by default** — the admin UI throws cert warnings; supply a real cert (`cert_path`/`key_path`) for the phishing server so landing pages look legitimate.
- **A real domain + valid certificate** make landing pages convincing; default IP/self-signed pages get flagged by browsers and mail filters.
- **Captured credentials are sensitive data** — store the `gophish.db` securely and purge it at engagement end; submitted passwords are recorded in plaintext-equivalent form.
- **Config is JSON not YAML** — malformed `config.json` stops startup; validate before launching.
- Confirm exact API endpoints/fields with the API reference for your build — paths are stable but request bodies evolve between releases.
