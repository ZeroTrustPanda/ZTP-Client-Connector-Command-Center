# Changelog

## 4.1.0 — 2026-12-15

First public release, as **ZTP Client Connector Command Center**.

### Security
- The client secret is saved encrypted (AES-256-GCM, key derived from a password you choose)
  instead of readable in `config.json`. A secret left by an earlier build is moved as soon as
  a password is set. `COMMAND_CENTER_PASSWORD` unlocks unattended runs; `--reset-secret`
  starts over when the password is lost.
- The server listens on this computer only; the `--host` option is gone.
- Vanity domain and cloud are validated, URL overrides must be `https`, and the client
  secret must be typed again when the sign-in host changes.
- Scripts run only with a per-response nonce. The page loads nothing from other hosts.
- CSV cells that start with a tab or carriage return are escaped as well as `= + - @`.
- Service status values other than On, Off and Error are no longer passed to the page.

### Fixed
- Soft remove reported success and hid devices when one batch failed. Only confirmed
  batches are now recorded, and a retry sends nothing twice.
- Two data races between report requests and target or download changes.
- Two copies sharing a data folder could write duplicate snapshots. A lock file now
  prevents it, and `--pull-once` hands the pull to the copy that is already running.
- Timestamps with a US time-zone name were read as UTC.
- Windows 11 26H1, Windows 10 and 11 LTSC, and macOS 10.x were classified wrongly; a
  release now counts as supported through its last day.
- Two machines in active use with the same name and user were merged into one.
- Merging duplicate records no longer depends on the order the API returns them in, so the
  pull summary and the reports always show the same device counts.
- Devices in the API's `Remove pending` state are counted as removal pending, not "other".
- A damaged data file is set aside and the program starts, instead of failing.
- Stops cleanly: a pull in progress is cancelled and files are finished before exit.

### Faster
- The annotated device list is worked out once per pull instead of once per request: at
  100,000 records the Overview went from 1.6 s to 0.1 s per request.
- App profiles are read at most every 12 hours instead of on every pull, and the sign-in
  is kept when unrelated settings are saved.
- The page shares one copy of each response between tabs and makes no calls on resize.
- History is thinned to one pull a day after 35 days and dropped after 400.

### Accessibility and usability
- Every tile, row and chart segment can be reached and opened from the keyboard.
- Dialogs trap focus, close on Escape and return focus to where it was.
- Tabs follow the standard keyboard pattern and each tab keeps its own filters and sort in
  the address bar.
- Text and chip colours meet WCAG AA contrast. The layout no longer scrolls sideways on a
  phone.
- One **Download CSV** button per tab. A banner shows when the program has stopped.

### Removed
- Third-party logos and web fonts.
- Unused campaign endpoints and the `/static/` route.

### Tests
- Unit and integration tests, run with the race detector in CI.
- `tools/mocktenant`, a mock API that counts calls, and `tools/clicktest`, a browser test
  of every tab against it.
