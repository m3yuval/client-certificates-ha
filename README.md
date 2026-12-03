# Client Certificates for Home Assistant

Issue, rotate, and track per-device TLS client certificates for Home Assistant Link.

## Install

**Requires:** Home Assistant OS, Core 2026.12+, and Supervisor 2026.11.0+.

In **Settings → Apps → Install app → ⋮ → Repositories**, add `https://github.com/m3yuval/client-certificates-ha`. Install and start **Client Certificates**, then open its Web UI as an administrator over HTTPS.

## Set up

1. **Create a CA.** Export an encrypted backup and store the CA passphrase separately.
2. **Issue one certificate per device.** Choose **Prepare secure download → Save client certificate**. Import the password-protected `.p12` as a **VPN & app user certificate** on Android, or in the iOS Companion app when prompted.
3. **Test enforcement.** From a verified local admin session, select **Set up Home Assistant Link** and start the trial. Core restarts. Check that local access still works, a certified client connects to Link on cellular, and a separate client without a certificate is rejected. Only then select **Keep certificate enforcement**. Unconfirmed trials roll back after about five minutes.

**Force also affects local Core HTTPS.** Use it only with a certified local admin client and an independent recovery path. Link enforcement does not protect other routes or replace normal login.

## Manage certificates

- **Rotate:** Issue a new key and certificate under the same name. Install and test it first.
- **Rename:** Change the display label only.
- **Download again:** Available if an encrypted copy was retained.
- **Expiry alerts:** Daily in Home Assistant from 60 days before expiry until the record is deleted, including after expiry.

**Rotate and Delete do not revoke certificates.** Never share private keys, bundles, or passphrases.
