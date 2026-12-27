# ProofChain

An audit and AI-governance workpaper platform. Engagements are isolated workspaces, and every action is recorded in a tamper-evident, hash-chained audit trail.

> Educational assurance aid. Not a statutory audit opinion or legal certification.

## Status: Part 1 of 8 (foundation)

Delivered in this part:

- MySQL 8.4 storage via SQLAlchemy, with Alembic migrations.
- Engagement creation with validation, isolated per engagement.
- Append-only, SHA-256 hash-chained audit log. MySQL triggers block `UPDATE` and `DELETE`.
- Verification that recomputes every hash and reports the first broken event.
- Web UI (engagement list, create form, engagement detail with integrity status) and JSON endpoints.
- CLI: `migrate`, `list`, `verify-audit`.
- Test suite covering schema, validation, chain integrity, tamper detection, concurrency, isolation, and the web and API surface.

Not yet built: data ingestion, policy mapping, detection, workpapers, review workflow, evaluation lab. See the roadmap in the project chat.

## Requirements

- Windows PowerShell or any shell
- Python 3.12
- Docker Desktop (runs MySQL)

## Setup

Run these from the project root (`D:\BIG4\proofchain`).

1. Create `.env` with local secrets. A generated `.env` already exists on the development machine and is git-ignored. For a fresh clone, create it with these keys:

   ```
   PROOFCHAIN_DB_PASSWORD=<choose a strong password>
   MYSQL_ROOT_PASSWORD=<choose a strong password>
   PROOFCHAIN_DATABASE_URL=mysql+pymysql://proofchain:<same password as PROOFCHAIN_DB_PASSWORD>@127.0.0.1:3307/proofchain
   ```

2. Start MySQL:

   ```powershell
   docker compose up -d
   ```

3. Create the virtual environment and install dependencies:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

4. Apply migrations:

   ```powershell
   .\.venv\Scripts\python.exe -m app.cli migrate
   ```

## Run

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
```

Then open http://127.0.0.1:8000. Health check: http://127.0.0.1:8000/healthz

## Test

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Tests rebuild a disposable `proofchain_test` database from the migrations on every run. They never touch the `proofchain` working data.

## Verify an audit trail

```powershell
.\.venv\Scripts\python.exe -m app.cli verify-audit <engagement-slug>
```

Exit code 0 means every hash was recomputed and linked correctly. Exit code 1 reports the first altered event.

## Design notes

- **Money** will be stored as integer cents (first used in Part 2).
- **Timestamps** are UTC with microsecond precision (`DATETIME(6)`).
- **Hash chain:** each event hashes its canonical JSON content plus the previous event's hash, per engagement. Appends lock the engagement row, so concurrent writers keep sequence numbers gap-free.
- **Migrations** are written explicitly so the schema can be reviewed line by line.

## Known limitations (Part 1)

- **No authentication.** The actor name and role are self-declared. Real identity and roles arrive with the review workflow in Part 7.
- **Append-only is enforced by triggers, and the hash chain detects tampering.** Anyone with write access to the database can drop the triggers. The chain still exposes an edit, but only if someone runs the verification.
- **`log_bin_trust_function_creators=1`** is set in `docker-compose.yml` so the application user can create the triggers while binary logging is on. This is a local development setting, not a production configuration.
- **Single-node only.** Engagement locks use MySQL row locks, which are sufficient for one application instance.
