# Pentest layer plan

Branch: `feature/pentest-layer`, cut from `fix/security-issues` (which is cut from `main`).
No pentest code is written yet.

## What the codebase means for the design

| Finding in the code | Consequence |
|---|---|
| Schema comes from `db.create_all()`, which never adds columns to existing tables. | Add Alembic (Flask-Migrate), with a baseline for existing databases. |
| `_renumber_scans()` rewrites scan IDs after a delete. | `source_scan_id` would silently point at another scan. Stop renumbering (decision 1). |
| `/api/findings` returns every user's rows, and a rescan deletes findings by `scan_id`. | Pentest findings get `job_id` and no `scan_id`. Existing finding and dashboard queries stay recon-only. |
| RBAC decorators read the session, but the React app uses JWT on `/api`. | Add a JWT `api_permission_required` decorator for `/api/pentest/*`. |
| `_run_command` trims output only after capturing all of it. | New runner that caps output while streaming and kills the process group. |
| Scans run in threads inside Gunicorn. | Only pentest jobs move to the queue. Recon threads stay as they are. |
| Target IP checks happen before a tool does its own DNS lookups and redirects. | Also isolate scanners on the Docker network and check egress (see Safety). |
| Compose and config contain default passwords and secrets. | Remove them and fail on missing values (decision 2). |

## Data model

- `findings`, new columns: `job_id`, `tool`, `cve_id`, `cvss`, `evidence`, `remediation`,
  `verification_status` (`potential` / `confirmed` / `false_positive`), `dedup_key`.
  `scan_id` becomes nullable. Existing NVD matches are set to `potential`.
- `pentest_jobs`: `id`, `mode` (`from_report` / `full`), `source_scan_id`, `target`, `status`,
  `progress`, `started_by`, `scope`, `authorization_ref`, `domain_verification_id`, `error`,
  `created_at`, `started_at`, `finished_at`.
- `domain_verifications`: `id`, `user_id`, `domain`, `token`, `method` (`dns` / `file`), `proof`,
  `verified_at`, `expires_at`.

## Endpoints (`/api/pentest`)

| Method and path | Permission |
|---|---|
| `POST /verifications`, `POST /verifications/<id>/check`, `GET /verifications` | `pentest:from_report` |
| `POST /jobs` (`mode=from_report`) | `pentest:from_report` |
| `POST /jobs` (`mode=full`) | `pentest:full` |
| `GET /jobs`, `GET /jobs/<id>`, `GET /jobs/<id>/findings`, `GET /jobs/<id>/report` | `pentest:from_report`, owner or admin |
| `POST /jobs/<id>/cancel` | `pentest:from_report`, owner or admin |
| `PATCH /findings/<id>` (verification status) | `pentest:from_report`, owner or admin |

`pentest:from_report` goes to `authorized`, `privileged` and `admin`. `pentest:full` goes to `admin`.
Every start, stop, verification attempt and result view is written to `audit_logs`.

**Both modes send active traffic, so both require a verified domain.** It is checked when the job is
created and again when the worker starts it.

## Ownership verification

- DNS: TXT record at `_recon-verify.<domain>`. It covers that domain and its subdomains.
- File: `https://<domain>/.well-known/recon-verify.txt`, no redirects. It covers that host only.
- IP addresses and public suffixes are refused. Proof expires after 90 days.

## Safety

- Argument lists only, never `shell=True`. Targets come from the verified record, not free text.
- Each tool gets a hard timeout, a request rate limit and an output-size cap.
- Nuclei: exclude `dos`, `fuzz` and `intrusive` templates; turn off out-of-band callbacks (Interactsh);
  pin the tool and template versions.
- ZAP: internal network only, no published port, API key from `.env`, scope limited to the target.
- Scanner containers cannot reach MySQL or private address ranges. A worker needs MySQL and Redis,
  so the tools run in containers separate from it where possible. No Docker socket is mounted.
- Private and reserved IP blocking stays. Pentest jobs ignore `ALLOW_PRIVATE_TARGETS`.

## Phases (test and commit each, then wait for "continue")

| # | Work | Main files |
|---|---|---|
| 1 | Migrations, models, NVD labelling | `models.py`, `migrations/`, `requirements.txt`, `docker-entrypoint.sh`, `services/scan_service.py` |
| 2 | Redis, RQ worker, progress, cancel, timeouts, safe runner | `docker-compose.yml`, new `pentest/jobs.py`, `pentest/runner.py`, `config.py`, env examples |
| 3 | Ownership verification | new `pentest/verification.py`, `routes/pentest_routes.py` |
| 4 | Permissions, decorators, audit logging | `services/rbac_service.py`, `decorators.py`, `app.py` |
| 5 | Nuclei | `backend/Dockerfile`, new `pentest/tools/nuclei.py` |
| 6 | ZAP (`web_dast`) | `docker-compose.yml`, new `pentest/tools/web_dast.py` |
| 7 | Wapiti in its own container, subprocess only | new `deploy/wapiti/`, `pentest/tools/wapiti.py` |
| 8 | `from_report` and `full` modes, duplicate merging | new `pentest/orchestrator.py`, `pentest/dedup.py` |
| 9 | Pentest page and report export | `recon_frontend/src/app/pages/recon/Pentest.tsx`, `routes.tsx`, `api/pentest.ts` |
| 10 | Remaining tests, README | `backend/tests/`, `backend/README.md` |

Phases 3 and 4 add endpoints together: each endpoint has its permission check from its first commit.
RQ is chosen over Celery because it is smaller and enough for this. No pentest job can be started
through the API until phases 3 and 4 are both in.

The new tools are orchestrated from a `backend/pentest/` package, not added to `FULL_MODULES`,
so passive, active and full recon scans do not change.

## Decisions needed

1. **Stop renumbering scans after delete?** Recommended: yes. IDs will then have gaps.
2. **Remove all default secrets?** Recommended: yes. Local setups without a full `.env` will stop starting.
3. **`feature/web-security-checks`:** it changes active and full scans, so it is not included here.
   Merge it separately if you want it.

## Not testable in this cloud workspace (expected)

Live scans against real domains, real DNS TXT lookups, and possibly the full Docker Compose stack.
Parsers and checks will be tested with recorded sample output and local stubs.
