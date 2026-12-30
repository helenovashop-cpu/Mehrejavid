# Mehr Javid — Charity Case Management

🇬🇧 English documentation: [docs/en/README.md](docs/en/README.md)

A lightweight, Persian-language (RTL) web app for managing a medical charity: beneficiary case registration and tracking, accounting, and donor tracking.

Built for [موسسه خیریه درمانی مهر جاوید](https://mehrejaviid.ir), and designed so other small Persian-speaking charities can reuse it.

## Why

Small charities in Iran rarely have affordable software for case management and transparent accounting, and almost nothing exists as open source with proper Persian/RTL support. This project aims to fill that gap.

## Screenshots

Persian RTL, responsive, with light/dark themes.

| Desktop | Mobile | Dark |
|---|---|---|
| ![Desktop](docs/screenshots/login-desktop.png) | ![Mobile](docs/screenshots/login-mobile.png) | ![Dark](docs/screenshots/login-dark.png) |

## Features

- Beneficiary (مددجو) case registration and follow-up
- Accounting and donor tracking
- Online donations through Tcart (تیکارت), with receipts and an admin report
- OTP login and SMS notifications (Najva)
- Admin panel
- Runs on ordinary shared hosting (cPanel / LiteSpeed)

## Tech stack

- Frontend: HTML / CSS / JavaScript (`index.html`)
- Backend: PHP + SQLite (`api.php`)
- Online donations: `donate.html` (donor page), `donate.php` (Tcart gateway), `donations-admin.js` (admin report tab)

## Setup

1. Upload the files to a PHP-enabled host.
2. Copy `config.example.php` to `config.php` and fill in your settings (SMS key, optional Tcart payment keys).
3. Open the site. On first run an admin account is created: username `admin`, with the password from `config.php` or an auto-generated one saved in `data/INITIAL_ADMIN_PASSWORD.txt`. You must change it at first login; then delete that file.

> No real beneficiary or donor data is included in this repository.

## Tests

```
php tests/smoke_test.php
php tests/patient_flow_test.php
php tests/messaging_test.php
php tests/accounting_admin_test.php
```

Runs `api.php` on a temporary PHP server with a throw-away database and checks CSRF, authorization and login rate-limiting. Requires PHP with `curl` and `pdo_sqlite`.

## Demo with fake data

```
php tools/demo_seed.php
```

Starts a throw-away local instance (default http://127.0.0.1:8088/) pre-filled with invented donors, accounts and transactions. Login: `admin` / `demo-Admin-12345`. Nothing is written to your real `data/`.

## Roadmap

See [ROADMAP.md](ROADMAP.md) and [CHANGELOG.md](CHANGELOG.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## Status

Actively maintained. Roadmap: better financial reports, tests, English docs, easier multi-charity setup.

## License

MIT — see [LICENSE](LICENSE).
