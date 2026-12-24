# Red Planet Shop

A small Mars-themed online store built with Flask and SQLite, used to practise web application security.

> **Warning:** This is a training project with demo accounts and publicly served backup files. Run it locally only. Do not deploy it to the internet or enter real data.

## Features

- Product listing, sorting, search and reviews
- Registration, login and password reset (with an in-app mailbox)
- Cart, checkout, orders, invoices and refunds to store credit
- Admin dashboard, user CSV export and image URL import

## Security measures

- Salted password hashing
- Expiring, single-use password reset tokens
- Ownership checks on orders, invoices and user data
- Protection against path traversal, open redirects and SSRF

## Tech stack

Python, Flask, SQLite, Gunicorn, Docker

## Getting started

```bash
git clone https://github.com/thanmai09/cyber-track-repo.git
cd cyber-track-repo
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000

The database is recreated on every start, so your changes are reset.

### Docker

```bash
docker compose up --build
```

The Compose file exposes port 5000 on all network interfaces, so use it only on a trusted network.

## Demo accounts

| Username | Password | Role |
|---|---|---|
| admin | admin123 | Admin |
| alice | alice-pass-1 | Customer |
| bob | bob-pass-1 | Customer |

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | Random | Signs sessions; required in production mode |
| `APP_ENV` | `development` | Set to `production` to require `SECRET_KEY` |
| `HOST` | `127.0.0.1` | Host for `python app.py` |
| `PORT` | `5000` | Port for `python app.py` |

## Tests

```bash
python -m unittest test_security -v
```

## Project structure

```
app.py             Application and routes
templates/         HTML templates
invoices/          Sample invoices
test_security.py   Security tests
Dockerfile         Container build
docker-compose.yml Local container setup
```
