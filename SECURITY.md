# Security

## Reporting a problem

Please report security problems privately through GitHub: **Security → Report a vulnerability**
on this repository. Do not open a public issue for them.

## How the program protects your tenant

- **This computer only.** The web server listens on `127.0.0.1` and refuses requests whose
  Host header is not this computer, which blocks DNS rebinding. There is no option to listen
  on the network, because the program has no sign-in.
- **Request token.** Anything that changes state needs a token that is created at every
  launch and embedded in the page. Other websites cannot read it.
- **Content Security Policy.** Only the page's own script runs (per-response nonce), and the
  page loads nothing from other hosts.
- **Where the secret goes.** The client secret is only sent to the sign-in host built from
  your vanity domain and cloud, which may contain only letters, digits and hyphens. A URL
  override must be `https`, and changing the sign-in host requires typing the secret again.
  The secret is never sent to the browser.
- **The secret is encrypted at rest.** The client secret is saved only in `secrets.enc`,
  encrypted with AES-256-GCM. The key is derived from a password you choose
  (PBKDF2-HMAC-SHA256, 600,000 rounds) and is held in memory only: no key file, no copy of
  the password and no readable secret is written to disk. After a restart the program asks
  for the password; until then pulls are paused and nothing is sent to the tenant.
- **Certificate checks are always on.** A custom CA bundle can be added for TLS inspection;
  verification cannot be turned off.
- **One write action.** Soft remove on the Cleanup tab is the only call that changes the
  tenant. It needs devices to be selected, the count typed, and a server-side check that
  every device is still a cleanup candidate. Force remove is never called.

## What you should know

- **The password is the key.** A short or reused password weakens the encryption; use a long
  one. If it is lost, the secret cannot be recovered: start once with `--reset-secret` and
  enter the client secret again. While the program is running and unlocked, the secret is in
  its memory, as it has to be to sign in.
- **Unattended use.** Set `COMMAND_CENTER_PASSWORD` and the program unlocks itself at start,
  or supply the credentials through `ZSCALER_CLIENT_ID`, `ZSCALER_CLIENT_SECRET`,
  `ZSCALER_VANITY_DOMAIN` and `ZSCALER_CLOUD`. Environment values are never written to disk;
  protect whatever sets them.
- **Upgrading from an earlier build.** Builds before 4.1 kept the secret readable in
  `config.json`. This version warns about it and removes it from that file as soon as you
  set a password.
- **The data folder holds device data**: hostnames, user names, and the reasons users typed
  when they turned a service off. Treat it like any export from the admin portal.
- **Give the API client the least it needs.** View only is enough for everything except
  Cleanup.
- **Release binaries are not code signed.** Check them against `SHA256SUMS.txt`, or build
  from source.
