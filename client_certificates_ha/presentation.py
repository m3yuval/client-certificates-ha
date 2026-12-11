"""Script-free Home Assistant Ingress presentation."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from html import escape

from .pki import issued_at_for_display

INSTALL_FIRST_WARNING = (
    '<aside class="install-first" aria-label="Lockout warning">'
    '<strong>Install a client certificate before applying changes</strong>'
    '<p>Do not apply changes until you have installed a valid, trusted client certificate '
    'on at least one device you can use to sign in as a Home Assistant administrator. '
    'Otherwise you may lock yourself out. Keep a separate way to recover access.</p>'
    '</aside>'
)

PRESENTATION_CSS = """
:root{
  color-scheme:light dark;
  font:16px/1.45 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"DejaVu Sans",Arial,sans-serif;
  --bg:#edf5f5;--surface:#fff;--inset:#f2f8f8;--ink:#123138;--muted:#435f65;
  --edge:#b9cdd0;--accent:#075d57;--on-accent:#fff;--accent-soft:#d1efe9;
  --danger:#92283e;--danger-soft:#fce8eb;--warn:#674306;--warn-soft:#fff2c4;
  --shadow:0 .3rem 1.2rem #153f4810;
}
@media(prefers-color-scheme:dark){
  :root{
    --bg:#101c22;--surface:#172830;--inset:#192f37;--ink:#edf8fa;--muted:#bdd4d8;
    --edge:#47636a;--accent:#a2efda;--on-accent:#092d29;--accent-soft:#254d47;
    --danger:#ffbeca;--danger-soft:#4d2e3a;--warn:#ffe0a0;--warn-soft:#4d3a1e;
    --shadow:0 .3rem 1.2rem #0003;
  }
}
*,*::before,*::after{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;font-family:inherit;background:var(--bg);color:var(--ink);overflow-wrap:anywhere}
main{max-width:65rem;margin:auto;padding:clamp(.75rem,3vw,2.5rem)}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(1.5rem,4vw,2.1rem);line-height:1.16;letter-spacing:-.025em;margin:.2rem 0 1rem}
h2{font-size:1.12rem;letter-spacing:-.012em}
h3{font-size:1rem}
p+p{margin-top:.5rem}
a{color:var(--accent);text-underline-offset:.18em}
:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
section:not(.inventory){background:var(--surface);border:1px solid var(--edge);border-radius:1rem;
  padding:1rem;margin:.9rem 0;box-shadow:var(--shadow)}
section:not(.inventory)>*+*{margin-top:.65rem}
form{display:grid;grid-template-columns:minmax(0,1fr);gap:.75rem;max-width:32rem}
label{display:grid;gap:.3rem;font-size:.91rem;font-weight:600}
input,button{font:inherit;max-inline-size:100%;min-inline-size:0}
input:not([type=checkbox]):not([type=hidden]){width:100%;padding:.65rem .7rem;background:var(--inset);
  color:var(--ink);border:1px solid var(--edge);border-radius:.55rem}
input[type=checkbox]{accent-color:var(--accent)}
button,.action{
  width:fit-content;min-height:2.75rem;padding:.5rem .68rem;border:1px solid var(--edge);
  border-radius:.55rem;background:var(--surface);color:var(--ink);font-weight:700;
  font-size:.86rem;line-height:1.2;text-decoration:none;white-space:normal;overflow-wrap:anywhere;
  display:inline-flex;align-items:center;justify-content:center;cursor:pointer
}
button{justify-self:start}
button:hover,.action:hover{background:var(--inset)}
button:disabled{opacity:.65;cursor:default}
.action.primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.action.primary:hover{filter:brightness(.94)}
.action.danger{color:var(--danger)}
.icon{width:1.05rem;height:1.05rem;flex:none;stroke:currentColor;fill:none;
  stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;margin-right:.32rem}
summary{cursor:pointer;font-weight:650;min-height:2.75rem;padding:.6rem 0}
details[open]>summary{margin-bottom:.25rem}
a,button,summary,input{touch-action:manipulation}
.notice,.status{background:var(--warn-soft);color:var(--warn);padding:.7rem .8rem;
  border:1px solid currentColor;border-radius:.65rem;margin:.75rem 0}
.heading-row,.ca-top,.ca-actions,.settings-status{
  display:flex;flex-wrap:wrap;align-items:center;gap:.45rem .65rem}
.heading-row,.ca-top{justify-content:space-between}
.install-first{background:var(--warn-soft);color:var(--warn);padding:.85rem 1rem;
  border:2px solid currentColor;border-radius:.65rem;margin:.75rem 0 1rem}
.install-first strong{display:block;font-size:1.1rem;margin-bottom:.3rem}
.submit-changes{margin:.35rem 0 .8rem}
.submit-changes .action{font-size:.95rem;padding-inline:.9rem}
.ca-top h2{display:flex;align-items:center}
.ca-top h2 .icon{width:1.25rem;height:1.25rem;color:var(--accent)}
.pill{display:inline-flex;align-items:center;width:fit-content;
  border-radius:2rem;padding:.23rem .57rem;font-size:.73rem;font-weight:750;line-height:1.2;
  color:var(--accent);background:var(--accent-soft)}
.pill::before{content:"";height:.4rem;width:.4rem;border-radius:50%;background:currentColor;margin-right:.35rem}
.pill.warn{color:var(--warn);background:var(--warn-soft)}
.pill.danger{color:var(--danger);background:var(--danger-soft)}
.pill.quiet,.count{color:var(--muted);background:var(--inset)}
.count{font-size:.8rem;font-weight:700;border:1px solid var(--edge);border-radius:.5rem;padding:.22rem .5rem}
.cert-list{list-style:none;padding:0;margin:.55rem 0 .8rem;display:grid;gap:.32rem}
.cert-card{border:1px solid var(--edge);border-radius:.65rem;min-width:0;background:var(--surface)}
.cert-fold>summary{
  list-style:none;display:grid;grid-template-columns:minmax(0,1fr) auto auto;align-items:center;
  gap:.42rem;min-height:2.75rem;margin:0;padding:.4rem .62rem;font-size:.9rem;color:var(--ink)
}
.cert-fold>summary::-webkit-details-marker{display:none}
.cert-fold>summary::marker{content:""}
.cert-fold>summary::after{
  content:"";width:.42rem;height:.42rem;border:solid var(--muted);border-width:0 2px 2px 0;
  transform:rotate(45deg);margin:0 .18rem .16rem
}
.cert-fold[open]>summary::after{transform:rotate(225deg);margin-bottom:-.14rem}
.cert-fold>summary:hover{background:var(--inset);border-radius:.58rem}
.cert-name{min-width:0;overflow-wrap:anywhere}
.cert-facts,.caption,.metadata,.settings-status{color:var(--muted);font-size:.82rem}
.ca-identity{display:grid;gap:.15rem}
.ca-name{font-weight:750;overflow-wrap:anywhere}
.cert-body{display:grid;gap:.48rem;border-top:1px solid var(--edge);padding:.55rem .62rem .65rem}
.metadata{display:grid;gap:.25rem;text-align:start;min-width:0}
.metadata code{overflow-wrap:anywhere}
.cert-actions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.38rem}
.cert-actions .action{width:100%;min-width:0}
.cert-actions .secondary-disabled{color:var(--muted);font-weight:500;background:var(--inset);cursor:default}
.ca-actions form{display:block;margin:0}
.ca-details>summary{font-size:.82rem;color:var(--muted)}
.settings-status{padding-block:.25rem .85rem}
.empty{padding:1rem;background:var(--inset);border:1px dashed var(--edge);
  border-radius:.65rem;color:var(--muted);margin:.6rem 0 .9rem}
.issue-panel summary{color:var(--accent)}
hr{border:0;border-top:1px solid var(--edge);margin:.7rem 0}
@media(max-width:24rem){
  main{padding:.7rem}
  section:not(.inventory){padding:.68rem}
  .cert-actions .action{padding-right:.34rem;padding-left:.34rem;font-size:.8rem}
}
"""

_ICON_PATHS = {
    "ca": '<path d="M12 3l7 3v5c0 4.5-2.8 7.5-7 10-4.2-2.5-7-5.5-7-10V6z"/><path d="m9.5 12 1.7 1.7 3.3-3.4"/>',
    "rotate": '<path d="M19 8a7.5 7.5 0 1 0 .6 6.6M19 4v4h-4"/>',
    "rename": '<path d="m14.5 5.5 4 4M5 19l4.5-1 10-10-3.5-3.5-10 10z"/>',
    "download": '<path d="M12 4v11m-4-4 4 4 4-4M6 19h12"/>',
    "delete": '<path d="M5 7h14m-1 0-1 12H7L6 7m3 0V4h6v3"/>',
}


def _icon(name: str) -> str:
    return (
        '<svg class="icon" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" '
        f'focusable="false">{_ICON_PATHS[name]}</svg>'
    )


def _password(name: str, label: str, *, new: bool = False) -> str:
    options = ' minlength="12" autocomplete="new-password"' if new else ' autocomplete="off"'
    return f'<label>{label}<input name="{name}" type="password" required{options}></label>'


def _expiry(raw: str, now: datetime) -> tuple[str, str, str]:
    expires = datetime.fromisoformat(raw).astimezone(UTC)
    delta = expires - now
    if delta <= timedelta(0):
        return expires.date().isoformat(), "Expired", "danger"
    if delta <= timedelta(days=60):
        return expires.date().isoformat(), "Expires soon", "warn"
    return expires.date().isoformat(), "Valid", ""


def _certificate(device: dict, now: datetime) -> str:
    raw_serial = device["serial"]
    serial = escape(raw_serial, quote=True)
    raw_expiry = escape(device["expires"], quote=True)
    date, status, tone = _expiry(device["expires"], now)
    managed = bool(device.get("issuer_ca"))
    kind = "" if managed else " · Shared CA"
    issued = issued_at_for_display(device)
    issued_label = (
        f'Issued <time datetime="{issued.isoformat()}">{issued:%d/%m/%y %H:%M} UTC</time>'
        if issued else "Issue date not recorded"
    )
    pending_removal = bool(device.get("removal_pending"))
    if pending_removal:
        status, tone = "Pending removal", "warn"
        actions = '<p class="caption">Use Submit changes to apply the removal.</p>'
    else:
        saved = (
            f'<a class="action" href="download-again/{serial}">{_icon("download")}Download again</a>'
            if device.get("retained")
            else '<span class="action secondary-disabled">No saved bundle</span>'
        )
        revocation_requested = bool(device.get("revocation_requested"))
        if revocation_requested:
            kind += " · revocation requested"
        rotate = (
            '<span class="action secondary-disabled">Rotation unavailable</span>'
            if revocation_requested or not managed
            else f'<a class="action primary" href="rotate/{serial}">{_icon("rotate")}Rotate</a>'
        )
        revoke = (
            f'<a class="action danger" href="revoke/{serial}">Prepare revocation</a>'
            if managed and not revocation_requested else ""
        )
        actions = f"""<div class="cert-actions">
    {rotate}
    <a class="action" href="rename/{serial}">{_icon("rename")}Rename</a>
    {saved}
    <a class="action danger" href="delete/{serial}">{_icon("delete")}Delete record</a>
    {revoke}
  </div>"""
    return f"""
<li class="cert-card">
<details class="cert-fold" name="client-certificates">
  <summary><span class="cert-name">{escape(device["label"])}</span><span class="pill {tone}">{status}</span></summary>
  <div class="cert-body">
  <p class="cert-facts">Expires <time datetime="{raw_expiry}" title="{raw_expiry}">{date}</time> (UTC)</p>
  {actions}
  <p class="metadata">{issued_label}{kind}<br>Serial <code>{serial}</code></p>
  </div>
</details>
</li>"""


def _issue_form(hidden: str, opened: bool) -> str:
    return f"""
<section class="issue-panel">
<details{' open' if opened else ''}>
<summary>Issue new certificate</summary>
<form method="post" action="issue">
{hidden}
<label>Device label<input name="label" maxlength="64" required></label>
<label>Validity (days)<input name="days" type="number" min="1" max="365" value="365" required></label>
{_password("ca_password", "CA passphrase")}
{_password("bundle_password", "Bundle passphrase", new=True)}
{_password("confirm", "Confirm bundle passphrase", new=True)}
<label><span><input type="checkbox" name="retain" value="yes" checked> Keep encrypted copy for re-download</span></label>
<p class="caption">Use a different bundle passphrase. Without a saved copy, download now.</p>
<button type="submit" class="action primary">Issue certificate</button>
</form>
</details>
</section>"""


def _ca_card(ca: dict, now: datetime, hidden: str) -> str:
    date, state, tone = _expiry(ca["expires"], now)
    return f"""
<section class="ca-card">
<div class="ca-top"><h2>{_icon("ca")} Certificate authority</h2><span class="pill {tone}">{state}</span></div>
<div class="ca-identity">
<p class="ca-name">{escape(ca.get("name") or "Unnamed CA")}</p>
<p class="caption">Expires <time datetime="{escape(ca["expires"], quote=True)}">{date}</time> (UTC)</p>
</div>
<details class="ca-details">
<summary>CA details &amp; backup</summary>
<p class="metadata">SHA-256 fingerprint <code>{escape(ca["fingerprint"])}</code></p>
<div class="ca-actions">
<a class="action" href="ca.pem">Download public CA (PEM)</a>
<form method="post" action="backup">{hidden}<button type="submit">Prepare encrypted CA backup</button></form>
</div>
<p class="caption">Keep the backup and CA passphrase separately.</p>
</details>
</section>"""


def _empty_ca(hidden: str) -> str:
    return f"""
<section>
<h2>Create a certificate authority</h2>
<p class="caption">Choose a unique passphrase. Keep it offline.</p>
<form method="post" action="initialize">
{hidden}
{_password("ca_password", "New CA passphrase", new=True)}
{_password("confirm", "Confirm CA passphrase", new=True)}
<button type="submit" class="action primary">Create CA</button>
</form>
</section>
<section>
<details>
<summary>Restore from backup</summary>
<form method="post" action="restore" enctype="multipart/form-data">
{hidden}
<label>Encrypted backup<input type="file" name="backup" accept=".backup" required></label>
{_password("ca_password", "Original CA passphrase")}
<button type="submit">Restore CA</button>
</form>
</details>
</section>"""


def dashboard_html(snapshot: dict, csrf: str, notifications: bool, message: str, *, daily_alerts: bool = True) -> str:
    """Return an escaped dashboard fragment with no scripts or external assets."""
    hidden = f'<input type="hidden" name="csrf" value="{escape(csrf, quote=True)}">'
    notice = f'<p class="status" role="alert">{escape(message)}</p>' if message else ""
    ca = snapshot["ca"]
    if not ca:
        return notice + _empty_ca(hidden)
    now = datetime.now(UTC)
    devices = [device for device in snapshot["devices"] if not device.get("archived")]
    cards = [_certificate(device, now) for device in reversed(devices)]
    inventory = (
        '<ul class="cert-list" role="list">' + "".join(cards) + '</ul>'
        if cards else '<p class="empty">No client certificates yet.</p>'
    )
    daily = "Daily expiry alerts on · from 60 days" if daily_alerts else "Daily expiry alerts off"
    summary = "Expiry summary on" if notifications else "Expiry summary off"
    return f"""{notice}
{_ca_card(ca, now, hidden)}
<section class="inventory" aria-labelledby="inventory-heading">
<div class="heading-row"><h2 id="inventory-heading">Client certificates</h2><span class="count">{len(devices)}</span></div>
{inventory}
</section>
{_issue_form(hidden, opened=not devices or bool(message))}
<div class="settings-status"><span>{daily}</span><span>·</span><span>{summary}</span></div>
<footer class="submit-changes">
{INSTALL_FIRST_WARNING}
<a class="action primary" href="trust-setup">Submit changes</a>
</footer>"""
