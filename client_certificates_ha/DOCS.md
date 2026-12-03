# Client Certificates

This proof of concept issues password-protected client certificates and tracks their expiry. Open the Web UI from an administrator session. To configure trust, install a device certificate, verify local access and an independent recovery path, then open **Manage certificate trust**. Staging the bundle restarts Core. Before keeping the trial, verify fresh allowed and denied connections; if you use Link, test that route separately.

Never share a CA private key, device private key, or PKCS#12 password. The setup copies only the public CA PEM to Home Assistant's shared SSL directory. Use separate strong passphrases for the signing CA and for exported device bundles.

For installation, shared-CA migration, dedicated-certificate revocation, and recovery, see the repository README. Do not consider an inventory change to be revocation.

Deleting an issuance record affects only the inventory, future expiry notices,
and future backups. It does not invalidate the issued client certificate.
If Android Companion cannot download a bundle, try issuing and downloading it
in the same authenticated HTTPS session in Chrome.

When Core serves HTTPS directly, the separate Force trial also requires client certificates on local HTTPS. Prepare a certified local admin browser and an independent recovery route before using it.

**Daily critical expiry reminders** are enabled by default in Home Assistant. They begin 60 days before expiry and continue daily, even after expiry, until the certificate record is deleted. They are persistent Home Assistant notifications, not critical phone pushes.
