# Recon / Attack Surface Scanner

## Folder Structure

```text
project_recon/
  backend/
    app.py
    config.py
    extensions.py
    models.py
    decorators.py
    security.py
    gunicorn_conf.py
    Dockerfile
    .dockerignore
    requirements.txt
    .env
    .env.example
    routes/
      __init__.py
      auth_routes.py
      scan_routes.py
      admin_routes.py
    services/
      auth_service.py
      scan_service.py
      audit_service.py
      rbac_service.py
    templates/
      login.html
      create_user.html
  recon_frontend/
    src/
      app/
        context/AuthContext.tsx
        lib/api.ts
        components/auth/RequireAuth.tsx
        pages/recon/NewScan.tsx
        pages/recon/ScanResults.tsx
        pages/recon/ReconDashboard.tsx
    vite.config.ts
  deploy/
    nginx/recon.conf
  docker-compose.yml
```

## Security Model

- No public registration route.
- Session-based auth for the legacy pages; JWT for the `/api` endpoints used by the React app.
- bcrypt password hashing.
- CSRF protection for state-changing requests.
- RBAC with DB tables `roles`, `permissions`, `role_permissions`, `user_roles`.
- Roles:
  - `basic`: passive scans only
  - `authorized`: passive + active
  - `admin`: full scans + user management
- Decorator and runtime permission enforcement with HTTP `403`.
- Audit logs written to `audit_logs` table.

## API Endpoints

Auth:
- `GET /csrf` (or `/auth/csrf`)
- `POST /login` (or `/auth/login`)
- `POST /logout` (or `/auth/logout`)
- `GET /me` (or `/auth/me`)

Scan:
- `POST /scan` (payload: `target`, `scan_mode`)
- `GET /scan`
- `GET /scan/<id>`
- Also available: `/scans`, `/scans/passive`, `/scans/active`, `/scans/full`

Admin:
- `POST /admin/users`
- `GET /admin/users`
- `GET /admin/audit-logs`

## Local Setup

### 1) Backend

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Set DB config in `.env` (example already uses `scanner_db`):

```env
DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=root
DB_PASSWORD=ROOT
DB_NAME=scanner_db
```

Seed RBAC and create admin:

```powershell
flask --app app.py seed-rbac
flask --app app.py create-admin
```

Run backend:

```powershell
flask --app app.py run --host 0.0.0.0 --port 5000
```

### 2) Frontend

```powershell
cd ..\recon_frontend
npm install
npm run dev
```

Frontend dev server: `http://localhost:5173`

## Frontend Integration Notes

- All frontend requests use `credentials: include`.
- CSRF token is fetched from `/csrf` automatically by `src/app/lib/api.ts`.
- Login page posts to `/login`.
- Scan page posts to `/scan`.
- Unauthorized routes redirect to `/login`.
- Permission errors are surfaced in UI.

## Database Notes

- ORM models are aligned to existing MySQL schema:
  - `roles.role_name`
  - `permissions.permission_name`
  - `scans.result_json`
- Scan records are created as `running` then updated to `completed`/`failed` with full JSON result.

## Pentest Layer

Authorized active testing with Nuclei, OWASP ZAP and Wapiti. It sends real attack traffic:
use it only on systems you own or have written permission to test.

### Setup (Docker Compose)

Add these to `.env` next to `docker-compose.yml` (see `.env.docker.example`), along with
`SECRET_KEY`, `JWT_SECRET` and `ADMIN_PASSWORD`:

| Variable | Purpose |
|---|---|
| `REDIS_PASSWORD` | Job queue password. Letters and digits only. |
| `ZAP_API_KEY` | Random string you make up; the worker uses it to control ZAP. |
| `WAPITI_API_TOKEN` | Random string you make up; the worker uses it to control Wapiti. |
| `PENTEST_JOB_TIMEOUT_SECONDS` | Optional, default 3600. |
| `PENTEST_RATE_LIMIT` | Optional requests per second, default 20. |

```bash
docker compose up -d --build
docker compose ps          # backend, worker, redis, zap and wapiti should be Up
```

The worker needs Linux, so on Windows run it through Docker.

### Using it

1. **Pentest > Domains:** add a domain, publish the proof, click **Check now**. The proof is either
   - a `TXT` record `_recon-verify.<domain>` with `recon-verify=<token>` (also covers subdomains), or
   - `https://<domain>/.well-known/recon-verify.txt` containing that line (that host only, no redirect).

   A proof lasts 90 days and is checked again when a job starts.
2. **New pentest:** choose *From a scan report* (a completed recon scan of a verified domain) or
   *Full pentest* (admin only; assumes HTTPS). Give an authorization reference and confirm.
3. **Results:** follow progress, cancel, mark findings confirmed or false positive, export CSV or JSON.

If a tool is shown as failed, partial or skipped, the results are incomplete. An empty list is
never proof that a target is secure.

### Permissions

| Permission | Roles | Allows |
|---|---|---|
| `pentest:from_report` | privileged, authorized, admin | Domains, scan-based pentests, own results |
| `pentest:full` | admin | Full pentests |

Admins can see every user's pentest jobs.

### API (`/api/pentest`, JWT)

| Method and path | Purpose |
|---|---|
| `GET`, `POST /verifications` | List or add domains |
| `POST /verifications/<id>/check` | Check the proof (`method`: `dns` or `file`) |
| `GET /sources` | Completed scans that can be tested from |
| `GET`, `POST /jobs` | List or start pentests |
| `GET /jobs/<id>`, `GET /jobs/<id>/findings` | Progress and results |
| `POST /jobs/<id>/cancel` | Stop a job |
| `GET /jobs/<id>/report?format=csv\|json` | Export |
| `PATCH /findings/<id>` | Set `verificationStatus` |

### Safety limits

- Private and reserved addresses are refused.
- One queued or running job per user; starting jobs and checking domains are rate-limited.
- Tools get argument lists (never a shell), no app secrets, a timeout and an output cap.
- Nuclei runs without the external callback server or update check, and skips
  denial-of-service, fuzzing, intrusive and brute-force templates.
- ZAP and Wapiti run on a separate Docker network with no route to MySQL, Redis or the backend.
  That network still has outbound access, so firewall the host if it can reach sensitive services.

### Troubleshooting

- `required variable ... is missing`: add it to `.env`.
- `docker-entrypoint.sh: no such file or directory`: the script has Windows line endings. Convert
  it to LF (`.gitattributes` keeps fresh checkouts correct).
- A service keeps restarting: `docker compose logs --tail=40 <service>`.

### Tests

```bash
cd backend
pip install -r requirements.txt pytest
python -m pytest -q
```

The tests use stand-ins for Nuclei and ZAP, so they do not prove those tools work against a live target.

## Production (Gunicorn + Docker + Nginx)

### Gunicorn (Linux)

```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
gunicorn -c gunicorn_conf.py app:app
```

### Docker Compose

```bash
docker compose up -d --build
```

- MySQL service
- Flask backend (`gunicorn`) serving `recon_frontend/dist`
- Nginx reverse proxy (`deploy/nginx/recon.conf`)

## Linux VPS Deployment Steps

1. Provision Ubuntu server and open ports 80/443.
2. Install Docker + Docker Compose plugin.
3. Copy project to `/opt/recon`.
4. Set secure production env values (required; production fails fast if default placeholders are used):
   - strong, high-entropy `SECRET_KEY` (must not use default placeholders)
   - strong, high-entropy `JWT_SECRET` (must not use default placeholders)
   - `SESSION_COOKIE_SECURE=1`
   - production DB credentials
   - `CORS_ORIGINS=https://your-domain.com`
5. Run `docker compose up -d --build`.
6. Put TLS in front (Let's Encrypt + nginx/certbot or external LB).
7. Enable log shipping and monitoring.

## Security Hardening Recommendations

1. Add MFA for admin users.
2. Store secrets in a secret manager (not plain `.env` on prod).
3. Add account lockout and IP reputation checks for login.
4. Add centralized audit log pipeline (SIEM).
5. Add CI policy checks.
6. Add automated tests for auth/RBAC/scan flows.
