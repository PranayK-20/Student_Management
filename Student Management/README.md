# Multi-Tenant College Student Management System

Two matching versions (**Secure Edition** and **Vulnerable Edition**) of a multi-tenant College Student Management System built with **FastAPI**, **HTML/CSS/JavaScript**, and **PostgreSQL**.

## Project Structure

```text
Student Management/
├── db/
│   └── init_db.sql          # PostgreSQL schema & initial tenants/roles
├── frontend/
│   ├── index.html           # Semantic multi-tenant web UI
│   ├── styles.css           # Responsive styles, container-query table, dialogs
│   └── app.js               # Frontend client logic
├── secure_app/
│   ├── main.py              # FastAPI routes (with all 5 security controls)
│   ├── models.py            # SQLAlchemy ORM models
│   ├── schemas.py           # Strict Pydantic input validation
│   ├── database.py          # PostgreSQL connection & session
│   └── security.py          # PBKDF2 hashing, JWT + DB revocation, RBAC
├── vulnerable_app/
│   ├── main.py              # FastAPI routes (controlled vulnerabilities)
│   ├── models.py            # SQLAlchemy ORM models
│   ├── schemas.py           # Permissive input schemas
│   ├── database.py          # PostgreSQL connection & session
│   └── security.py          # Weak token & header-override RBAC
├── init_db.py               # Creates PostgreSQL DB/tables & seeds demo data
├── requirements.txt
├── .env.example
└── README.md
```

## Setup & PostgreSQL Initialization

1. Update `.env` with your local PostgreSQL password in `DATABASE_URL`:
   ```env
   DATABASE_URL=postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/student_management_db
   ```
2. Install dependencies (if not already installed):
   ```powershell
   pip install -r requirements.txt
   ```
3. Initialize the PostgreSQL database, tables (`tenants`, `roles`, `users`, `students`, `sessions_tokens`), and demo seed data:
   ```powershell
   python init_db.py
   ```

## Running Both Versions

Run the **Secure Edition** (port `8000`):
```powershell
uvicorn secure_app.main:app --reload --port 8000
```

Run the **Vulnerable Edition** (port `8001`):
```powershell
uvicorn vulnerable_app.main:app --reload --port 8001
```

Open `http://127.0.0.1:8000` (Secure) or `http://127.0.0.1:8001` (Vulnerable) in your browser, or view API docs at `/docs`.

## Security Regression Tests

Install the development dependencies and run the hardened-app regression suite. It contains 80 security-focused cases plus 21 API workflow and tenant-management cases:

```powershell
pip install -r requirements-dev.txt
python -m pytest -m "not vulnerable and not postgres"
```

The default suite uses isolated, temporary SQLite databases and overrides each app's database dependency; it does not connect to or modify the configured development database. The optimistic-locking tests simulate competing clients by submitting a stale record version after a newer write.

Four additional tests exercise truly simultaneous writes against PostgreSQL. First create a dedicated local test database whose name ends in `_test` (for example, `student_management_test`); never point this variable at your development or production database. Set `TEST_DATABASE_URL` in the environment (or local `.env`) to a URL for that database, then run:

```powershell
$env:TEST_DATABASE_URL = "postgresql+psycopg://USER:PASSWORD@localhost:5432/student_management_test"
python -m pytest -m postgres
```

The PostgreSQL fixture creates a unique temporary schema per test and drops only that schema afterward. It will refuse non-local database hosts or database names that do not end in `_test`.

Run the six intentionally vulnerable comparison checks separately:

```powershell
python -m pytest -m vulnerable
```

Those checks document expected weaknesses in the vulnerable fixture; they are not hardened-build acceptance tests. To run both suites, use `python -m pytest`.

## Seeded Multi-Tenant Accounts (Password: `Password@123`)

| Username | Role | College (Tenant) |
|---|---|---|
| `rahul` | Admin | ABC College (Tenant 1) |
| `amit` | Teacher | ABC College (Tenant 1) |
| `priya` | Student | ABC College (Tenant 1) |
| `sneha` | Student | ABC College (Tenant 1) |
| `karan` | Admin | XYZ College (Tenant 2) |
| `meera` | Teacher | XYZ College (Tenant 2) |
| `rohan` | Student | XYZ College (Tenant 2) |
| `vikram` | Admin | PQR College (Tenant 3) |
| `neha` | Teacher | PQR College (Tenant 3) |
| `arjun` | Student | PQR College (Tenant 3) |
