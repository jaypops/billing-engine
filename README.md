# Billing Engine

A subscription billing engine with a Rust (Axum) API and a Next.js frontend. It handles payments through Paystack and stores data in PostgreSQL.

## Features

- User authentication: sign up, sign in, email verification, forgot and reset password
- Google sign-in (coming soon)
- Subscription management
- Payment processing and payment attempt tracking via Paystack
- Saved payment authorizations
- Interactive API documentation with Scalar (OpenAPI via `utoipa`)
- Argon2 password hashing
- SQL migrations managed with SQLx

## Tech Stack

**Backend** (`billing-engine-backend`)
- Rust (edition 2024), Axum 0.8, Tokio
- PostgreSQL 17 with SQLx
- `utoipa` + `utoipa-scalar` for OpenAPI docs
- `tracing` for logging, `tower-http` for CORS and request tracing

**Frontend** (`billing-engine-frontend`)
- Next.js 16, React 19, TypeScript
- Tailwind CSS 4, shadcn/ui, Base UI
- React Hook Form + Zod

**Infrastructure**
- Docker Compose (PostgreSQL)

## Prerequisites

- [Rust](https://rustup.rs/) 1.85 or newer
- [Node.js](https://nodejs.org/) 20 or newer, with npm
- [Docker](https://docs.docker.com/get-docker/) and Docker Compose
- A [Paystack](https://paystack.com/) account and test secret key

## Getting Started

### 1. Start the database

From the repository root:

```bash
docker compose up -d
```

This starts PostgreSQL 17 on **port 5433** with a persistent `pgdata` volume. The compose file only runs the database. The backend and frontend run on your machine.

Stop it with:

```bash
docker compose down
```

### 2. Run the backend

```bash
cd billing-engine-backend
cp .env.example .env
# edit .env and fill in your values
cargo run
```

Start the database first, because the SQL queries are checked against it at build time.

### 3. Run the frontend

```bash
cd billing-engine-frontend
npm install
npm run dev
```

Create `billing-engine-frontend/.env.local` with the backend URL (see below). The app runs at http://localhost:3000.

## Environment Variables

Names only. Never commit real values.

**Backend** (`billing-engine-backend/.env`, copy from `.env.example`)

| Variable | Required | Description |
| --- | --- | --- |
| `DATABASE_URL` | Yes | PostgreSQL connection string (host `localhost`, port `5433`) |
| `PAYSTACK_SECRET_KEY` | Yes | Paystack secret key |
| `AUTHORIZATION_ENCRYPTION_KEY` | Yes | Key used to encrypt saved payment authorizations |
| `PORT` | No | Port the API listens on (default `3000`) |

The backend exits at startup if a required variable is missing or empty.
`PAYSTACK_TEST_REFERENCE` is only needed to run the Paystack integration tests.

**Frontend** (`billing-engine-frontend/.env.local`)

| Variable | Description |
| --- | --- |
| `NEXT_PUBLIC_API_URL` | Base URL of the backend API (for example `http://localhost:8080`) |

The Next.js dev server uses port 3000 by default, so set the backend `PORT` to something else (for example `8080`) when running both locally.

## API Documentation

With the backend running, open `/docs` on its address, for example `http://localhost:8080/docs`.

## Scripts

**Frontend**

| Command | Description |
| --- | --- |
| `npm run dev` | Start the dev server |
| `npm run build` | Create a production build |
| `npm run start` | Run the production build |
| `npm run lint` | Run ESLint |

**Backend**

| Command | Description |
| --- | --- |
| `cargo run` | Run the API |
| `cargo build --release` | Create a release build |
| `cargo test` | Run tests |

## Project Structure

```
billing-engine/
├── docker-compose.yml          # PostgreSQL service
├── billing-engine-backend/     # Rust + Axum API
│   ├── migrations/             # SQL migrations
│   ├── src/
│   ├── build.rs
│   └── Cargo.toml
└── billing-engine-frontend/    # Next.js app
    ├── app/                    # Routes (App Router)
    ├── components/
    ├── lib/
    ├── public/
    └── package.json
```

## License

No license has been chosen yet. Until one is added, all rights are reserved.
