# 🐼 ZTP Client Connector Command Center

A single-file dashboard for a Zscaler Client Connector fleet: which versions are out there,
which devices are behind, which operating systems are out of support, who turned a service
off and why, and which old records can be cleaned up.

It runs on your own computer, reads your tenant through the Zscaler OneAPI, and keeps its
history in a folder next to the program. Nothing is sent anywhere except to your own tenant.

> **Independent project.** This is a community tool by ZeroTrustPanda. It is not a Zscaler
> product, and Zscaler does not support or endorse it. "Zscaler" and "Zscaler Client
> Connector" are trademarks of Zscaler, Inc.

## What you get

| Tab | What it answers |
| --- | --- |
| Overview | How much of the fleet is on the target version, and how that has moved |
| Needs attention | Devices that are behind, stuck, or carry a known Client Connector advisory |
| Versions | Version mix per platform, and how each version has grown or shrunk |
| Devices | Every active device, searchable and sortable, with its history |
| Estate | Every record in the tenant: active, stale and not registered, with duplicates merged |
| OS report | Operating system releases and whether the vendor still supports them |
| Posture | The posture profile each device must pass, a built-in baseline, and service status |
| Who disabled | Who turned ZIA, ZPA or ZDX off, when, and the reason they typed |
| Cleanup | Old records that are safe to soft remove, and a log of every removal |

Every tab has one **Download CSV** button. Every number on a tile opens the list behind it.

## Quick start

1. Download the file for your computer from the [Releases](../../releases) page and check
   it against `SHA256SUMS.txt`. The binaries are not code signed, so Windows SmartScreen and
   macOS Gatekeeper will ask before the first run.
2. Run it. Your browser opens at `http://127.0.0.1:8765`.
3. Follow the setup wizard: vanity domain, client ID, client secret, a password to encrypt
   the secret with, then **Test and save connection**.

To look around first without a tenant, run it with `--demo` (on Windows, double-click
`Start demo.bat`). Demo mode uses a synthetic fleet and saves nothing.

### The API client

Create an API client in ZIdentity (**Integration → API Clients**) and give it a Client
Connector API role:

| To use | The role needs |
| --- | --- |
| Everything except Cleanup | View only: enrolled devices, app profiles and device posture |
| Cleanup (soft remove) | Full access to enrolled devices |

Menu names differ a little between console versions. If sign-in works but the device list
fails, the Client Connector API may not be enabled for the tenant yet.

## What it calls

All calls go to your tenant's sign-in host and the OneAPI gateway for your cloud.

| Call | Used for | How often |
| --- | --- | --- |
| `POST /oauth2/v1/token` | Sign-in | Once, then reused until it expires |
| `GET /zcc/papi/public/v1/getDevices` | The device list | Every pull |
| `GET /zcc/papi/public/v1/application-profiles` | Posture profile per device | At most every 12 hours |
| `GET /zcc/papi/public/v1/downloadServiceStatus` | ZIA / ZPA / ZDX on, off or error | At most every 12 hours |
| `GET /zcc/papi/public/v1/downloadDisableReasons` | Who disabled | At most every 12 hours |
| `POST /zcc/papi/public/v1/removeDevices` | Soft remove, **only** when you confirm it on the Cleanup tab | On request |

Zscaler allows each export three downloads a day per organization, and 100 API calls an
hour. The program keeps its own count: scheduled pulls take at most two downloads of each
export a day, which leaves one for **Refresh now**, and it refuses a fourth instead of
sending it. Exports are never retried, because a retry would spend a download.

`removeDevices` is the only call that changes anything. Force remove is never used. See
[docs/api-notes.md](docs/api-notes.md) for the details and the open questions.

## Options

```
--port N          port to listen on, this computer only (default 8765)
--data-dir PATH   folder for settings and history (default: command-center-data next to the program)
--demo            run against a synthetic tenant; nothing is saved
--pull-once       pull once, save a snapshot and exit (for Task Scheduler or cron)
--no-browser      don't open the browser
--no-scheduler    no scheduled pulls in this process
--reset-secret    forget the saved client secret and its password, then exit
--version         print the version and exit
```

## The client secret and its password

The client secret is saved encrypted (AES-256-GCM) with a key made from a password you
choose. Neither the key nor the password is written to disk.

- After a restart the program asks for the password. Until you enter it, pulls are paused
  and the saved history is still shown.
- Change it under **Settings › Connection**.
- For unattended pulls, set `COMMAND_CENTER_PASSWORD` and the program unlocks itself.
- Lost password: run once with `--reset-secret`, then enter the client secret again. Your
  history is kept.

Credentials can also come from the environment instead of the settings page, and are then
never saved at all: `ZSCALER_CLIENT_ID`, `ZSCALER_CLIENT_SECRET`, `ZSCALER_VANITY_DOMAIN`,
`ZSCALER_CLOUD`.

Only one copy uses a data folder at a time. If the dashboard is already open, `--pull-once`
asks that copy to do the pull instead of starting a second one.

## Your data

The data folder holds:

| File | Contents |
| --- | --- |
| `config.json` | Settings. No secret |
| `secrets.enc` | The client secret, encrypted with your password |
| `snapshots.jsonl` | One summary line per pull |
| `devices.json` | The latest device list |
| `version_changes.jsonl` | Each version change seen on a device |
| `campaigns.json` | Target versions |
| `extras.json` | App profiles, service status, disable reasons, removal log |

History is kept in full for 35 days, then one pull a day for 400 days. Devices that have
left the tenant are forgotten after 90 days. To start again, close the program and delete
the folder. See [SECURITY.md](SECURITY.md) for how the program protects the tenant and
what to keep in mind about this folder.

## Build from source

Needs Go 1.24 or later. There are no third-party modules.

```sh
go build -o ztp-client-connector-command-center .   # this computer
./build.sh                                          # every platform, into dist/
```

## Tests

```sh
go vet ./...
go test -race ./...
```

`tools/mocktenant` is a small stand-in for the Zscaler API that counts every call it gets.
`tools/clicktest` drives the real page in a browser against demo mode and the mock tenant.
It checks that every number opens a list of the same size, that no click makes a call it
doesn't need, and that the export limit is never passed:

```sh
go build -o /tmp/ccc . && go build -o /tmp/mocktenant ./tools/mocktenant
pip install playwright
python3 tools/clicktest/clicktest.py /tmp/ccc /tmp/mocktenant --chrome "$(which google-chrome)"
```

## Known limits

- The two CSV exports have no published column list. The program finds columns by their
  header text and shows the headers it found if it can't read them.
- Per-check posture results (which check failed on which device) are not in the public
  API, so the Posture tab shows the required profile and a baseline it works out itself.
- ZDX experience scores need the ZDX API, which isn't part of every ZDX plan. The
  dashboard shows ZDX coverage instead.
- OS support dates and Client Connector advisories are built into the program and were
  last checked on 2026-12-14. Newer releases show as unknown until the tables are updated.

## Licence

[MIT](LICENSE)
