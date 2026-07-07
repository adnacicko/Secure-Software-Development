# SSSD 2026 — Secure Authentication System

A secure user authentication and session-management backend built for the **Secure Software System Design (SSSD)** course at International Burch University. It implements registration, login, email/SMS 2FA, SSO (Google & GitHub), password reset, trusted devices, refresh-token rotation, audit logging, and an admin panel API — all on top of Express, TypeScript, and MySQL.

## Features

- **Registration & login** with strict input validation (password strength, reserved usernames, disposable-email and phone checks, HIBP breach check)
- **Email verification** via token link
- **Two-factor authentication** over email or SMS (Infobip), plus one-time recovery codes
- **Trusted devices** — skip 2FA on recognized devices for 10 days
- **SSO login** with Google and GitHub OAuth
- **JWT access/refresh tokens** stored in httpOnly cookies, with refresh-token rotation and reuse detection
- **Password reset** via time-limited, hashed, single-use tokens
- **hCaptcha** challenge triggered after repeated failed login/reset attempts
- **Rate limiting** on sensitive endpoints (register, login, 2FA, password reset)
- **Audit logging** of security-relevant events (logins, failures, blocks, password changes, etc.)
- **Admin API** for blocking/unblocking users, managing roles, reserved usernames, and viewing audit logs
- **Swagger/OpenAPI docs** served at `/api/docs`
- Static demo frontend pages (register, login, 2FA, dashboard, reset password, SSO result)

## Tech Stack

- Node.js + TypeScript, Express 5
- MySQL (via `mysql2`)
- JWT (`jsonwebtoken`), `bcrypt` for password hashing
- `nodemailer` (SMTP/Mailgun) for email, Infobip for SMS
- `otplib` / `qrcode` for 2FA, `hCaptcha` for bot protection
- `googleapis` for Google OAuth
- Swagger UI for API docs

## Prerequisites

Make sure you have these installed before starting:

- **Node.js** 18+ and npm
- **MySQL** 8+ (local install, Docker container, or a hosted instance)
- A code editor (VS Code recommended)
- Accounts/credentials for the external services you want to enable:
  - SMTP provider (e.g. Mailgun) for sending emails
  - Infobip account for SMS 2FA
  - hCaptcha site for CAPTCHA
  - Google Cloud OAuth client (for Google login)
  - GitHub OAuth App (for GitHub login)

You don't need all of the above to run the core app — features that are missing credentials (e.g. SMS or SSO) simply won't work until configured.

## Getting Started

### 1. Clone the repository and pick the right branch

Each milestone lives on its own branch. The most complete version of the code is on `milestone3`:

```bash
git clone <your-repo-url>
cd sssd-2026-23004347
git checkout milestone3
```

### 2. Install dependencies

```bash
npm install
```

### 3. Set up environment variables

Copy the example file and fill in your own values:

```bash
cp .env.example .env
```

| Variable | Description |
|---|---|
| `PORT` | Port the server listens on (default `3000`) |
| `NODE_ENV` | `development` or `production` |
| `APP_URL` | Public base URL of the app (used in email links) |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASS` | MySQL connection details |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | Outgoing email (verification, 2FA, password reset) |
| `INFOBIP_API_KEY`, `INFOBIP_BASE_URL`, `INFOBIP_SENDER` | SMS 2FA delivery |
| `HCAPTCHA_SERVER_SECRET`, `HCAPTCHA_SITE_KEY` | CAPTCHA verification |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | Google SSO |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_REDIRECT_URI` | GitHub SSO |
| `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET` | Random secrets for signing JWTs (use 32+ random bytes, e.g. `openssl rand -hex 32`) |
| `JWT_ACCESS_TTL`, `JWT_REFRESH_TTL` | Token lifetimes (e.g. `5m`, `7d`) |

> Never commit `.env` — it's already listed in `.gitignore`.

### 4. Set up the database

Create a MySQL database and the tables the app expects. At minimum you'll need:

- `users` — account records (`fullName`, `username`, `email`, `phone`, `password`, `role`, `is_verified`, `is_blocked`, `is_2fa_enabled`, `verification_token`, `verification_token_expires`, …)
- `reserved_usernames` — usernames blocked from registration
- `refresh_tokens` — issued refresh tokens (`jti`, `user_id`, `expires_at`, `revoked_at`, `replaced_by`, `user_agent`, `ip`)
- `trusted_devices` — remembered devices that can skip 2FA
- `verification_codes` — one-time 2FA codes sent by email/SMS
- `recovery_codes` — hashed one-time backup codes for 2FA
- `password_reset_tokens` — hashed, time-limited password reset tokens with attempt counts
- `sso_pending_tokens` — short-lived tokens bridging SSO login and 2FA
- `audit_logs` — security event log (`actor_id`, `actor_role`, `action`, `object`, `object_id`, `ip_address`, `created_at`, …)

> There's no committed `schema.sql` in this repo yet — it's worth exporting one (`mysqldump --no-data`) once your schema is finalized and committing it so anyone can bootstrap the database in one step.

### 5. Run the project

For local development (auto-reloads on file changes):

```bash
npm run dev
```

For a production-style run:

```bash
npm run build
npm start
```

The API will be available at:

- `http://localhost:3000/ibu-sssd/api` — main API base path
- `http://localhost:3000/api/docs` — Swagger UI
- `http://localhost:3000/front` — static demo frontend pages

## Project Structure

```
src/
├── app.ts                     # Express app setup, middleware, static files
├── server.ts                  # Entry point — starts the HTTP server
├── config/                    # Env config + MySQL pool
├── controllers/                # OAuth (Google/GitHub) and 2FA setup controllers
├── middlewares/                # Auth guard, admin guard, rate limiters
├── routes/                    # All API endpoints
├── services/                   # Business logic: email, SMS, hCaptcha, HIBP,
│                                # sessions/JWT, TOTP, 2FA, audit log, alerts,
│                                # SSO, validation, password hashing
├── docs/                      # OpenAPI/Swagger spec
└── scripts/                    # One-off manual test scripts (not part of the app)
front/                          # Static demo pages (register, login, 2FA, dashboard, etc.)
```

## Notes on Branches & Workflow

This repo ha whole code on the main branch:

- `main` — protected; only merged in via reviewed pull requests


## Security Notes

- Passwords are hashed with `bcrypt` and checked against the Have I Been Pwned range API before acceptance.
- Access tokens are short-lived (~15 min); refresh tokens are rotated on every use and reuse is detected and logged.
- All sensitive endpoints are rate-limited, and repeated failures trigger an hCaptcha challenge.
- Never commit `.env`, real credentials, or production database access details to the repository.
