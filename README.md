# Client Certificates for Home Assistant

Issue, rotate, and track per-device TLS client certificates for Home Assistant Link.

> [!CAUTION]
> **Do not select Submit changes until you have installed a valid client certificate on at least one device you can use to sign in as a Home Assistant administrator.** Downloading the certificate is not enough. You may lock yourself out. Verify a separate recovery path first.

## Install

**Requires:** Home Assistant OS, Core 2026.12.2 or newer, and Supervisor 2026.11.0+.

In **Settings → Apps → Install app → ⋮ → Repositories**, add `https://github.com/m3yuval/client-certificates-ha`. Install and start **Client Certificates**, then open its Web UI as an administrator over HTTPS.

## Set up

1. **Create a CA.** Export an encrypted backup and store the CA passphrase separately.
2. **Issue one certificate per device.** Choose **Prepare secure download → Save client certificate**. Import the password-protected `.p12` as a **VPN & app user certificate** on Android, or in the iOS Companion app when prompted.
3. **Test enforcement.** From a verified local admin session, select **Submit changes**. Core restarts. Test fresh connections with an allowed certificate and without one. If you use Link, verify that route separately before keeping the trial. Unconfirmed trials roll back after about five minutes.

**Force also affects local Core HTTPS.** Use it only with a certified local admin client and an independent recovery path. Link enforcement does not protect other routes or replace normal login.

## Manage certificates

- **Rotate:** Create a replacement with the same name. Install it before **Submit changes**. Test it during the trial; keeping the change revokes the old certificate and removes its record and retained download.
- **Rename:** Change the display label only.
- **Download again:** Available if an encrypted copy was retained.
- **Expiry alerts:** Daily in Home Assistant from 60 days before expiry until the record is deleted, including after expiry.

**Delete / Revoke:** Deleting a dedicated certificate queues revocation and removes the record and retained download only after the change is kept. Deleting a shared-CA record is local-only: its certificate cannot be revoked individually. Existing trusted shared CAs are not changed automatically. Never share private keys, bundles, or passphrases.

## Remove safely

Uninstalling the app does not undo Home Assistant’s HTTP settings. Do not delete CA files while Core still references them.

1. From a working local administrator session with a trusted client certificate, confirm an independent recovery path and download a backup.
2. Open **Settings → System → Network → HTTP server**. Restore the previous **SSL peer certificate path** and **Require client certificates for remote access** settings. If the app introduced client-certificate enforcement, turn off the requirement and clear the app’s peer-CA path. Leave **SSL certificate path** and **SSL key path** unchanged; those are for server HTTPS.
3. Save. After Core restarts, test fresh connections on each route you use, including Link if enabled. Confirm only if access matches your intended policy. Core rolls back unconfirmed HTTP settings after about five minutes.
4. After confirming, uninstall **Client Certificates**. If you still need its certificate inventory, export an encrypted app backup before uninstalling.

See [Home Assistant HTTP settings](https://www.home-assistant.io/integrations/http/).
