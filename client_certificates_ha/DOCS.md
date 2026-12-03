# Client Certificates

This proof of concept issues password-protected client certificates and tracks their expiry. Open the Web UI from an administrator session. The app does not change Link or the HTTP configuration. Keep a verified local route into Home Assistant before enabling certificate authentication.

Never share a CA private key, device private key, or PKCS#12 password. The only file from the CA that should be copied to Home Assistant's shared SSL directory is the public PEM. Use separate strong passphrases for the signing CA and for exported device bundles.

For installation, rotation, recovery, and staging checks, see the repository README. Do not consider an inventory change to be revocation.

Deleting an issuance record affects only the inventory, future expiry notices,
and future backups. It does not invalidate the issued client certificate.
If Android Companion cannot download a bundle, try issuing and downloading it
in the same authenticated HTTPS session in Chrome.
