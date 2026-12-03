# Client Certificates for Home Assistant

Issue, rotate, and track per-device TLS client certificates for Home Assistant Link.

## Install

**Requires:** Home Assistant OS, Core 2026.12+, and Supervisor 2026.11.0+.

In **Settings → Apps → Install app → ⋮ → Repositories**, add `https://github.com/m3yuval/client-certificates-ha`. Install and start **Client Certificates**, then open its Web UI as an administrator over HTTPS.

## Set up

1. **Create a CA.** Export an encrypted backup and store the CA passphrase separately.
2. **Issue one certificate per device.** Choose **Prepare secure download → Save client certificate**. Import the password-protected `.p12` as a **VPN & app user certificate** on Android, or in the iOS Companion app when prompted.
3. **Test enforcement.** From a verified local admin session, open **Manage certificate trust** and select **Stage trust bundle**. Core restarts. Test fresh connections with an allowed certificate and without one. If you use Link, verify that route separately before keeping the trial. Unconfirmed trials roll back after about five minutes.

**Force also affects local Core HTTPS.** Use it only with a certified local admin client and an independent recovery path. Link enforcement does not protect other routes or replace normal login.

## Upgrade from a shared CA

The upgrade does not change active trust. Keep a backup and verify an independent recovery path. Issue replacement certificates, stage **Keep the shared CA during migration**, and verify both old and new clients before keeping the trial. Once every required device has migrated, including a backup admin device, stage **Trust dedicated certificates only**. Verify that new clients are allowed and old clients are blocked before keeping it.

## Manage certificates

- **Rotate:** Issue a new key and certificate under the same name. Install and test it first.
- **Rename:** Change the display label only.
- **Download again:** Available if an encrypted copy was retained.
- **Expiry alerts:** Daily in Home Assistant from 60 days before expiry until the record is deleted, including after expiry.

**Revoke:** Prepare revocation for a dedicated certificate, then stage, test, and keep the updated trust bundle. Rotate and Delete alone do not revoke certificates. Never share private keys, bundles, or passphrases.
