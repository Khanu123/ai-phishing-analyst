# Evaluation on 15 labelled emails (samples) · AI: none

- Phishing caught (flagged phishing or suspicious): **7/7**
- Phishing given the exact 'phishing' verdict: **7/7**
- False alarms on legitimate email: **0/8**

| Email | Label | Verdict | Risk | Decided by |
|---|---|---|---:|---|
| l01_northbank_real_statement.eml | benign | benign | 0 | rules |
| l02_password_reset_requested.eml | benign | benign | 0 | rules |
| l03_internal_it_maintenance.eml | benign | benign | 0 | rules |
| l04_supplier_invoice_pdf.eml | benign | benign | 0 | rules |
| l05_marketing_newsletter.eml | benign | benign | 4 | rules |
| l06_parcel_real_tracking.eml | benign | benign | 0 | rules |
| l07_colleague_photos_zip.eml | benign | benign | 4 | rules |
| l08_manager_urgent_request.eml | benign | benign | 0 | rules |
| p01_northbank_credential_harvest.eml | phishing | phishing | 100 | rules |
| p02_parcel_delivery_fee.eml | phishing | phishing | 100 | rules |
| p03_ceo_gift_card_fraud.eml | phishing | phishing | 53 | rules |
| p04_overdue_invoice_iso.eml | phishing | phishing | 53 | rules |
| p05_shared_document_lookalike.eml | phishing | phishing | 100 | rules |
| p06_payroll_zip_script.eml | phishing | phishing | 70 | rules |
| p07_mailbox_quota_injection.eml | phishing | phishing | 63 | rules |

Confusion matrix (rows = true label, columns = verdict):

| | phishing | suspicious | benign |
|---|---:|---:|---:|
| phishing | 7 | 0 | 0 |
| benign | 0 | 0 | 8 |

_Run at 2026-12-04T16:06:08+00:00. These samples were written for this project, so treat the numbers as a smoke test, not proof of real-world accuracy._
