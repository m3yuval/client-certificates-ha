# Client Certificates

> **Lockout warning:** Do not select **Submit changes** until you have installed a valid client certificate on at least one device you can use to sign in as a Home Assistant administrator. Downloading it is not enough. Verify a separate recovery path first.

Manage a private client CA from Home Assistant OS, issue an encrypted
PKCS#12 bundle for each device, and track expiry. Use **Submit changes** to start a reversible Core trust
trial. Direct Core HTTPS and Link can both be affected. Requires Supervisor
2026.11.0+ and Core 2026.12.2 or newer.
