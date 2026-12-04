# Client Certificates

This proof of concept issues password-protected client certificates and tracks their expiry. Open the Web UI from an administrator session. To configure trust, install a device certificate, verify local access and an independent recovery path, then open **Submit changes**. Staging the bundle restarts Core. Before keeping the trial, verify fresh allowed and denied connections; if you use Link, test that route separately.

Never share a CA private key, device private key, or PKCS#12 password. The setup copies only the public CA PEM to Home Assistant's shared SSL directory. Use separate strong passphrases for the signing CA and for exported device bundles.

For installation, rotation, dedicated-certificate revocation, and recovery, see the repository README. Do not consider an inventory change to be revocation.

Deleting a dedicated record queues revocation. The record and saved download are removed only after keeping the trust trial. A shared-CA record can be deleted locally, but that does not revoke the certificate. Existing shared trust is not changed automatically.
If Android Companion cannot download a bundle, try issuing and downloading it
in the same authenticated HTTPS session in Chrome.

When Core serves HTTPS directly, the separate Force trial also requires client certificates on local HTTPS. Prepare a certified local admin browser and an independent recovery route before using it.

**Daily critical expiry reminders** are enabled by default in Home Assistant. They begin 60 days before expiry and continue daily, even after expiry, until the certificate record is deleted. They are persistent Home Assistant notifications, not critical phone pushes.
