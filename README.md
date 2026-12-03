# Client Certificates for Home Assistant

Home Assistant OS app proof of concept for issuing and tracking per-device TLS client certificates for Home Assistant Link. This is a certificate manager, not a proxy. It does not change Home Assistant, DNS, the existing server certificate, or the mobile app.

## Install on a staging Home Assistant OS instance

1. Verify the instance runs Core 2026.12 or newer and Supervisor 2026.11.0 or newer.
2. In **Settings → Apps → Install app → ⋮ → Repositories**, add the URL of this repository and install **Client Certificates**. Alternatively, copy the `client_certificates_ha/` source directory into the Supervisor's [local apps folder](https://contributors.home-assistant.io/apps/first-app/#1-get-access-to-the-local-apps-folder) and install it under **Local apps**. Never copy a data or credential directory. Start the app and open its Web UI as an administrator over HTTPS, for example via Link before enforcing client certificates. Do not submit signing passphrases over plain HTTP. The app does not publish a port.
3. Create a dedicated signing CA with a unique strong passphrase. Create an encrypted recovery export before relying on the CA. Store the CA passphrase separately; it is required to restore the export. Refresh the export after issuance or renewal if you want the latest inventory available after recovery. Never use your CA key for the Home Assistant server certificate.
4. Issue a certificate for a device (for example, `Test phone`). Download the protected PKCS#12 file (`.p12`) while signed in as the same administrator, transfer it securely to the device, and install it as a [VPN & app user certificate on Android](https://companion.home-assistant.io/docs/getting_started/#tls-client-authentication). Delete temporary copies after testing. Keep the bundle and its password out of chat, tickets, and source control.
5. Copy only the CA's **public PEM** to Home Assistant's `/ssl` folder. In **Settings → System → Network → HTTP server**, set **SSL peer certificate path** to the public PEM and enable **Require client certificates for remote access**. First verify a separate local access path and keep it available; configuring a peer CA can also affect local HTTPS. Do not change the existing server certificate. Treat the Core restart/change as a staging action: verify local access first, and do not promote the pending HTTP configuration until verification succeeds. The app will not apply these settings in the POC. See the [HTTP integration docs](https://www.home-assistant.io/integrations/http/#http-server-settings).
6. With Wi-Fi off, confirm a fresh Companion session loads and a background sensor updates. Confirm a separate fresh client without a certificate cannot reach the login page. Verify local access still works.

## Renewal, expiration, and recovery

**Keep an encrypted copy** is selected by default for new issuances. Clear it before issuing if you do not want the app to retain the bundle. Saved copies are encrypted with the CA passphrase as part of the app's recovery snapshot, in addition to the bundle's own password protection. Encrypted recovery exports include these retained copies. Retrieve a saved bundle as an administrator with the original CA passphrase; you still need its original, separate bundle passphrase to install it. Bundles issued without this option cannot be recovered: issue a replacement instead.

If the Android Companion app reports a failed download, open Home Assistant over HTTPS in Chrome, sign in as an administrator, and open the app's Web UI there. Issue and download the bundle from the same browser session. Do not transfer an Ingress URL, bookmark a download link, or open it as a public link.

Enable optional in-Home-Assistant expiry notices by setting `notifications: true` in the app Configuration tab and restarting the app. The setting defaults off; the dashboard still tracks expiration. This uses Supervisor's Core API proxy, for which the app manifest declares Core API access. Notifications contain counts, not device names.

Issue a replacement certificate using the same device label and CA. Install and test it before removing the old credential from the device. Issuance is not remote deployment; renewals do not automatically update a phone. Deleting an issuance record removes it and any saved bundle from the dashboard and future expiry alerts and backups, not from already downloaded backups. It requires the CA passphrase and confirmation. Removing an old credential from a phone or deleting an inventory record does not revoke a certificate elsewhere. Link performs the TLS enforcement. There is no single-device revocation or active-session termination in this app.

Restore the encrypted recovery export into an empty app instance and verify that its public CA matches the original before using it. Recovery restores signing capability, inventory, and any retained encrypted bundles present when the export was created. It cannot recover a bundle that was not retained; issue a replacement instead. If the CA key is compromised, use the verified local route to replace the trust anchor and reissue all device certificates.

## Develop and test

Use Python 3.11 or newer and install `client_certificates_ha/requirements.txt`. Run `python -m unittest discover -s tests -v` from this directory. No real domains, house/device inventories, current credentials, or personal data belong in fixtures, logs, source, or issues.

## Not in the POC

The optional Link configuration wizard is a separate phase. It would use the Core configuration API, require deliberate enabling, preserve unrelated HTTP settings, and confirm local and remote access before promoting a pending change. There is no automatic change when a CA is created.
