# Roadmap

- [x] Beneficiary case registration & tracking
- [x] Accounting and donor tracking
- [x] Admin panel with roles and audit log
- [x] SMS/OTP login (Najva)
- [ ] Online payment gateway rollout (Tcart; `donate.php`)
- [x] Automated smoke tests for `api.php` (`tests/smoke_test.php` and `tests/patient_flow_test.php` and `tests/messaging_test.php` and `tests/accounting_admin_test.php` and `tests/survey_test.php` and `tests/financial_test.php` and `tests/document_review_test.php` and `tests/receipt_backup_test.php` and `tests/two_factor_test.php` and `tests/registration_test.php` and `tests/donation_test.php` and `tests/rate_limit_test.php`; covers patient login, requests and data isolation, auth, accounting, donors, the case lifecycle, admin accounts and settings; more coverage welcome)
- [ ] Split frontend/backend into smaller modules
- [x] English documentation (`docs/en`)
- [ ] Arabic documentation
- [x] Demo instance with fake data (`php tools/demo_seed.php`)
- [x] Multi-charity setup guide (`docs/en/multi-charity-setup.md`; making name/logo/accounts/SMS templates configurable without code edits is still open)
