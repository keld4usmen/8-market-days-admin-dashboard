# 8 Market Days — Admin Dashboard

A web-based administration dashboard for managing marketplace product submissions, reviewing products, approving or rejecting listings, updating product images, and maintaining an administrative audit trail.

## Project Overview

The 8 Market Days Admin Dashboard connects a React frontend to a FastAPI backend, with n8n automations handling marketplace operations through Google Sheets.

### Core Features

- Retrieve marketplace products from Google Sheets.
- View and manage pending product reviews.
- Approve or reject product submissions.
- Record administrator decisions and notes.
- Maintain an administrative audit log.
- Upload and replace product images using Cloudinary.
- Communicate with n8n through authenticated HTTP requests.

## WhatsApp Platform Preview

A standalone multi-business WhatsApp platform frontend prototype lives in [`whatsapp-platform/`](./whatsapp-platform/). It is separate from the marketplace administration dashboard; 8 Market Days is shown as its first sample workspace.

Run the preview from the repository root with `npm run whatsapp:dev` and build it with `npm run whatsapp:build`. The preview uses sample data only and does not connect to Meta or send WhatsApp messages. See [`whatsapp-platform/README.md`](./whatsapp-platform/README.md) for scope and production architecture notes.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React |
| Frontend tooling | Vite |
| Backend | Python / FastAPI |
| Automation | n8n Cloud |
| Database / operations store | Google Sheets |
| Image hosting | Cloudinary |
| HTTP requests | Requests |
| Environment management | python-dotenv |

## Architecture

1. The React dashboard provides the administrative interface.
2. The FastAPI backend handles dashboard API requests.
3. The backend communicates with authenticated n8n webhooks.
4. n8n reads and updates Google Sheets.
5. Administrative decisions are recorded in the Admin Audit Log.
6. Cloudinary stores uploaded product images.

## Project Structure

```text
8-market-days-admin-dashboard/
├── backend/
│   ├── main.py
│   ├── requirements.txt
│   └── .env.example
├── public/
├── src/
│   ├── App.jsx
│   ├── App.css
│   ├── main.jsx
│   └── index.css
├── .env.example
├── .gitignore
├── index.html
├── package.json
├── package-lock.json
├── README.md
└── vite.config.js
```

## Prerequisites

- Windows, macOS, or Linux
- Python 3.11 or later
- Node.js and npm
- Access to the configured n8n workflows
- A Google Sheets account with the required spreadsheet access
- A Cloudinary account for image uploads

## Local Installation

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd 8-market-days-admin-dashboard
```

### 2. Install frontend dependencies

```bash
npm install
```

### 3. Install backend dependencies

```bash
cd backend
python -m venv venv
```

Activate the virtual environment:

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create a `.env` file inside the backend folder using `backend/.env.example` as a reference.

Create a `.env` file in the project root using `.env.example` as a reference.

Never commit real credentials, API keys, or secrets to GitHub.

### 5. Start the backend

From the backend folder:

```bash
python -m uvicorn main:app --reload
```

Backend address:

`http://127.0.0.1:8000`

API documentation:

`http://127.0.0.1:8000/docs`

Health endpoint:

`http://127.0.0.1:8000/api/health`

### 6. Start the frontend

Open another terminal in the project root:

```bash
npm run dev
```

Frontend address:

`http://localhost:5173`

On Windows PowerShell, if script execution policy blocks `npm`, use:

```powershell
npm.cmd run dev
```

## Environment Variables

### Backend

The backend environment file must contain the required integration settings:

- `N8N_PRODUCTS_URL`
- `N8N_ADMIN_HEADER_NAME`
- `N8N_ADMIN_HEADER_VALUE`
- `N8N_UPDATE_IMAGE_URL`
- `FRONTEND_ORIGINS`
- Cloudinary configuration variables required by the image-upload endpoints.

Use placeholder values in `.env.example`. Never publish actual secrets.

### Frontend

For local development, create a root `.env` file or copy `.env.example`:

```env
VITE_API_URL=http://localhost:8000
```

The local URL is an HTTP development fallback only. Do not use it for production.

For the single-service production deployment, the frontend uses relative `/api`
paths, so API requests use the same origin as the dashboard. `VITE_API_URL` is
only a development override and is not required for the production build. Do
not commit `.env` files or real backend URLs containing credentials.

### Backend origin validation

Set the backend frontend-origin allowlist separately from the frontend API URL:

```env
ENVIRONMENT=production
FRONTEND_ORIGINS=https://admin.example.com
ALLOW_MISSING_ORIGIN_HEADERS=false
```

Use one or more exact HTTPS origins in `FRONTEND_ORIGINS`. Separate multiple origins with commas.

For local development:

```env
ENVIRONMENT=development
FRONTEND_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
ALLOW_MISSING_ORIGIN_HEADERS=false
```

Missing Origin and Referer headers are rejected unless `ENVIRONMENT=development` and `ALLOW_MISSING_ORIGIN_HEADERS=true`. This exception is never permitted in production.

### Upstash Redis

The backend uses the asynchronous Upstash Redis client for shared
administrator-login rate limiting. Login attempts are limited to five per
normalized username or client IP in a rolling 15-minute window. Local
development without Redis credentials continues to use the SQLite limiter.

Configure these backend environment variables:

- `UPSTASH_REDIS_REST_URL`
- `UPSTASH_REDIS_REST_TOKEN`
- `RATE_LIMIT_HMAC_SECRET` (at least 32 bytes; use a high-entropy secret)

In local development, both Redis variables may be left unset; configuring
only one is an error. When Redis is configured, the HMAC secret is also
required. Production requires all three variables. Redis errors in production
fail login closed with a generic service-unavailable response; the backend
does not require a Redis network connection during startup.

All production workers must use the same HMAC secret. It derives opaque Redis
identifiers for usernames and IP addresses; raw identifiers are not stored in
Redis keys. Rotating this secret changes those identifiers and resets access
to existing rate-limit keys, so coordinate rotations accordingly.

Keep all three values in private backend environment configuration. Never
expose them in frontend code, use `VITE_`-prefixed variables, or commit their
values.

## PostgreSQL schema migrations

Production admin-security tables are managed with Alembic. The Render service
must have `ENVIRONMENT=production` and `ADMIN_DATABASE_URL` configured in its
private environment. Do not put database credentials in `alembic.ini` or
command-line arguments.

Run the migration as a one-off or pre-deploy command before starting the web
service:

```bash
cd backend
python -m alembic -c alembic.ini upgrade head
```

The application does not create or alter the production schema at startup.
`init_db.py` is for local development only. Apply migrations to a fresh or
verified PostgreSQL schema; do not use `create_all()` as a substitute for
migrations or stamp an existing database without first verifying its schema.
Back up the existing SQLite database before any separately approved data
import. The SQLite-to-PostgreSQL data import is not part of this migration
setup.

## Single-service Render deployment

The production architecture serves the Vite-built React dashboard and FastAPI
API from one Render Web Service and one origin. Configure the service to use
the Docker environment, set the Render Root Directory to the repository root
(`.`), and use the existing root-level `Dockerfile`. The Dockerfile builds the
frontend, installs `backend/requirements.txt`, copies the generated `dist`
directory into the runtime image, and starts Uvicorn on Render's `PORT`.
No separate Render build or start command is needed when using this Dockerfile.

Set the Render health-check path to `/api/health`. FastAPI serves the dashboard
at `/`, its built assets and frontend routes from `dist`, and retains the API
and `/docs`, `/redoc`, and `/openapi.json` routes. Production frontend API
requests use relative paths and therefore remain same-origin; do not set a
production `VITE_API_URL` for this arrangement.

Configure production environment variables and all credentials only in
Render's private environment settings. Before starting the web service, apply
the PostgreSQL Alembic migration using the configured `ADMIN_DATABASE_URL`.
Administrator provisioning is a separate prerequisite: the schema migration
does not create or import an administrator account. Complete that approved
provisioning step before expecting admin login to work.

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Admin dashboard |
| GET | `/api/health` | Health check |
| GET | `/api/products` | Retrieve marketplace products |
| POST | `/api/products/update-status` | Approve or reject a product |
| POST | `/api/upload-image` | Upload a product image |
| POST | `/api/products/update-image` | Update a product image reference |

Confirm the current endpoint implementation in `backend/main.py` before relying on this table.

## n8n Integrations

### Product Retrieval

The Admin - Get Products workflow retrieves marketplace product records from Google Sheets.

### Product Status Updates

The 8MD - Admin - Update Product Status workflow:

1. Receives an administrator decision.
2. Processes product identification and row information.
3. Updates the product status.
4. Appends an audit record.
5. Returns a response to the backend.

### Product Image Updates

The product image workflow updates the relevant Google Sheets image URL after the backend uploads an image to Cloudinary.

## Google Sheets

The marketplace operations spreadsheet contains:

- `Products`
- `Admin Audit Log`

The audit log records the decision, product identifier, product name, administrator identity, notes, and timestamp.

## Security Considerations

- Keep all private credentials in environment files.
- Never expose the n8n admin key or Cloudinary API secret in frontend code.
- Keep `.env` and backup environment files excluded from Git.
- Restrict production CORS to trusted frontend origins.
- Implement and test real administrator authentication before public deployment.
- Use HTTPS for production services.
- Validate uploaded file types and file sizes.
- Do not treat CORS as an authentication mechanism.

## Testing Checklist

- [ ] Backend starts successfully.
- [ ] Health endpoint returns a healthy response.
- [ ] Frontend loads successfully.
- [ ] Products are retrieved from Google Sheets.
- [ ] Product approval works.
- [ ] Product rejection works.
- [ ] Product row targeting is correct.
- [ ] One audit entry is created per decision.
- [ ] Image upload succeeds.
- [ ] Image URL is updated in Google Sheets.
- [ ] Invalid uploads are rejected.
- [ ] Private credentials are excluded from Git.

## Deployment Status

The local product retrieval, approval/rejection, audit logging, and image replacement workflows have been tested successfully.

Production deployment remains subject to completion of authentication, security testing, environment configuration, and deployment validation.

## Contribution

Contributions should preserve existing API contracts, n8n workflow mappings, Google Sheets column mappings, and audit-log integrity.

## License

Specify the project's license before public distribution.
