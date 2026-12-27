# ProofChain

An audit and AI-governance workpaper platform. ProofChain is being built to test company records for financial anomalies and governance failures, and to link every claim in its workpapers to the evidence behind it.

> Educational assurance aid. Not a statutory audit opinion or legal certification.

## Status: part 1 of 8

Part 1 is the foundation the rest depends on: isolated engagements and an audit trail that shows when history has been changed.

| Part | Scope | State |
|---|---|---|
| 1 | Engagements and tamper-evident audit trail | Done |
| 2 | Synthetic engagement data, hidden answer key, file upload | Planned |
| 3 | Policy ingestion and mapping to ISO/IEC 42001, NIST AI RMF and the EU AI Act | Planned |
| 4 | Deterministic control tests | Planned |
| 5 | Machine-learning anomaly detection and combined ranking | Planned |
| 6 | Evidence-linked workpapers with re-verification | Planned |
| 7 | Maker-checker review workflow | Planned |
| 8 | Adversarial evaluation lab, Partner Brief and exports | Planned |

## Setup

You need Python 3.12 and Docker. Commands are for PowerShell, from the project root.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m app.cli init
docker compose up -d --wait
.\.venv\Scripts\python.exe -m app.cli migrate
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --port 8000
```

Then open http://127.0.0.1:8000.

`init` writes a git-ignored `.env` with random passwords and the audit key. **Back up `PROOFCHAIN_AUDIT_KEY` separately from the database.** Without it, existing audit trails cannot be verified.

### Upgrading a copy from before migration 0002

1. Add `PROOFCHAIN_APP_PASSWORD`, `PROOFCHAIN_OWNER_DATABASE_URL` and `PROOFCHAIN_AUDIT_KEY` to `.env`, and point `PROOFCHAIN_DATABASE_URL` at `proofchain_app`. `.env.example` shows the format.
2. Create the new database account, then migrate:

```powershell
docker compose up -d --wait
docker exec proofchain-mysql bash /docker-entrypoint-initdb.d/01-accounts.sh
.\.venv\Scripts\python.exe -m app.cli migrate
```

The migration checks every existing trail first and stops without changes if one is broken.

## How the audit trail works

- **Sealed events.** Each event carries an HMAC-SHA256 over its content and the previous event's seal. The key is kept outside the database, so someone who can edit rows still cannot produce valid seals.
- **Sealed head.** Each engagement also stores a sealed event count and newest seal, which exposes deleted events.
- **Record check.** The engagement's details are compared with those sealed in its creation event.
- **Restricted account.** The web app's database account can add audit events but cannot update or delete them. Triggers also block the schema owner.
- **Receipts.** A receipt is a small sealed file recording the trail's state. Kept outside the database, it exposes a rollback to an older copy.

```powershell
.\.venv\Scripts\python.exe -m app.cli verify-audit <slug>
.\.venv\Scripts\python.exe -m app.cli receipt <slug> receipt.json
.\.venv\Scripts\python.exe -m app.cli verify-audit <slug> --receipt receipt.json
```

`verify-audit` exits with 0 if the trail is intact, 1 if the integrity check fails, and 2 for any other problem.

### What it detects

| Change made directly in the database | Detected |
|---|---|
| Editing, reordering or removing events | Yes |
| Deleting the newest events, or all of them | Yes |
| Editing the engagement's details | Yes |
| Rebuilding the chain without the key | Yes |
| Restoring a complete older copy | Only with a later receipt |
| Deleting an engagement and its whole trail | No, unless you hold a receipt or other record of it |
| Any change by someone who also has the audit key | Only with a receipt whose history was changed |

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

The tests need the MySQL container. They rebuild their own `proofchain_test` databases and never touch the working one. They include simulated attacks with full database access, concurrent writers, and both outcomes of the re-sealing migration.

## Layout

| Path | Purpose |
|---|---|
| `app/audit.py` | Sealing, verification and receipts |
| `app/engagements.py` | Engagement validation and creation |
| `app/grants.py` | What the web app's database account may do |
| `app/main.py` | Web pages and JSON endpoints |
| `app/cli.py` | Setup, migration and verification commands |
| `migrations/` | Reviewed, hand-written schema changes |

## Limitations

- **No sign-in yet.** Names and roles are self-declared, so the trail proves what was recorded, not who typed it. Sign-in is planned with the review workflow in part 7. Until then, run ProofChain only on your own machine.
- **Detection, not prevention.** Someone with owner access to the database can still destroy data. Verification shows that it happened.
- **One audit key.** There is no key rotation yet.
- **Development database settings.** `docker-compose.yml` is meant for local use, not production.
