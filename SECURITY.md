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
- **Certificate checks are always on.** A custom CA bundle can be added for TLS inspection;
  verification cannot be turned off.
- **One write action.** Soft remove on the Cleanup tab is the only call that changes the
  tenant. It needs devices to be selected, the count typed, and a server-side check that
  every device is still a cleanup candidate. Force remove is never called.

## What you should know

- **The client secret is stored in plain text** in `config.json` inside the data folder. On
  macOS and Linux the file is readable only by you; Windows file permissions are not changed.
  Keep the data folder somewhere only you can read, or supply the credentials through the
  `ZSCALER_CLIENT_ID`, `ZSCALER_CLIENT_SECRET`, `ZSCALER_VANITY_DOMAIN` and `ZSCALER_CLOUD`
  environment variables, which are never written to disk.
- **The data folder holds device data**: hostnames, user names, and the reasons users typed
  when they turned a service off. Treat it like any export from the admin portal.
- **Give the API client the least it needs.** View only is enough for everything except
  Cleanup.
- **Release binaries are not code signed.** Check them against `SHA256SUMS.txt`, or build
  from source.
