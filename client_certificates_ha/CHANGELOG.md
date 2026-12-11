# Changelog

## 0.2.5

- Require Home Assistant Core 2026.12.2 or newer.
- Warn before applying certificate trust changes and require confirmation in the main submit form.
- Document how to remove the app without changing the server HTTPS certificate.

## 0.2.4

- Hide the redundant Dedicated CA label in certificate cards. Keep the shared-CA exception and revocation status visible.

## 0.2.3

- Show a compact UTC issuance date and time instead of generation labels; legacy records without an issuance time are marked as not recorded.

## 0.2.2

- Move **Submit changes** to the bottom of the dashboard and remove its caption. The trust trial is unchanged.

## 0.2.1

- Bring pending changes together under **Submit changes**, with Core's reversible trial.
- Rotate a dedicated certificate under the same name; remove the old trust, record and saved bundle only after the trial is kept.
- Delete dedicated records after trust removal; deleting shared-CA records only removes them from the inventory.

## 0.2.0

- Generate a dedicated CA per new client certificate, with matching expiry.
- Stage, verify and apply versioned public trust bundles for Home Assistant.
- Prepare per-certificate revocation without changing effective trust until the updated bundle is applied.
- Keep the previous shared CA during migration; retire it after replacement clients are verified.

## 0.1.10

- Fold the certificate inventory into compact rows with name and expiry status visible. Open one row for its details and actions.
- Show the CA certificate’s name and expiry date directly on its card.

## 0.1.9

- Rotate from a certificate card: issue a new key and certificate under the same name without deleting the old record.
- Rename a certificate’s display label without changing the signed certificate or original bundle.
- Simplify the dashboard and make certificate actions easier to find on mobile.
- Write privacy-preserving action outcomes to the app log and improve expiry-alert diagnostics.

## 0.1.8

- Show a daily critical Home Assistant reminder for each client certificate from 60 days before expiry until its record is deleted. This also covers expired and existing records.

## 0.1.7

- Prepare PKCS#12 downloads in the authenticated page before saving, without a second HTTP download request from Android’s system download manager. Keep a direct browser fallback.

## 0.1.6

- Add app store and app details artwork. No change to certificate behavior.

## 0.1.5

- Add an explicit Force trial for direct Core HTTPS. It affects both local HTTPS and Link, and still requires post-restart confirmation.

## 0.1.4

- Configure Home Assistant Link client certificate enforcement from the app using an opt-in Core trial.
- Keep or revert the trial only after restarting, with automatic rollback if not confirmed.

## 0.1.3

- Show issued certificates in responsive cards with compact expiry dates and expandable full serials.

## 0.1.2

- Use an authenticated short-lived download step for Android Companion and browsers.
- Delete individual issuance records from the app inventory without revoking the issued certificate.
- Offer encrypted bundle retention on new issuances, selected by default and removable before submitting.

## 0.1.1

- Support stable Supervisor 2026.11.0 and later, retaining all Ingress authorization checks. Core 2026.12 remains required.

## 0.1.0

- Create an encrypted local signing CA for client authentication.
- Issue and renew device certificates with protected PKCS#12 downloads.
- Track expiration and optionally report expiry counts in Home Assistant.
- Export encrypted recovery data and restore it to an empty app.
- Leave Home Assistant Link configuration manual.
