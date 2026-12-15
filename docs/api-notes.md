# API notes

What the program asks the Zscaler Client Connector API for, why, and what is still
unconfirmed. Everything here comes from Zscaler's public documentation and public SDKs.

## Sign-in

OAuth client credentials against the tenant's ZIdentity host, with the audience
`https://api.zscaler.com`:

| Cloud setting | Sign-in host | API host |
| --- | --- | --- |
| (blank) | `<vanity>.zslogin.net` | `api.zsapi.net` |
| `beta` and other named clouds | `<vanity>.zslogin<cloud>.net` | `api.<cloud>.zsapi.net` |
| `gov` | `<vanity>.zidentitygov.net` | `api.zscalergov.net` |
| `govus` | `<vanity>.zidentitygov.us` | `api.zscalergov.us` |

The token is reused until shortly before it expires. A 401 triggers one fresh sign-in and
one retry; nothing else is retried on an authorization failure.

## Limits

- 100 calls an hour for ordinary calls.
- 3 calls a day per organization for each download endpoint.

The program records every download in a rolling 24-hour log. Scheduled pulls space each
export at least 12 hours apart, and a manual refresh is refused once three have been used.
Downloads are never retried.

## Device list

`GET /zcc/papi/public/v1/getDevices?page=N&pageSize=5000`

Pages are read until one comes back short. If the first page is short of the page size the
program still asks for page 2 once, in case the tenant caps the page size below what was
asked for.

There is no stable per-machine identifier across re-enrolments, so the Estate tab merges
records itself: same hardware ID under several users is one shared machine; same hostname
and user with different hardware is one rebuilt machine, but only when the older record is
unregistered or has gone quiet. A hardware ID that appears under many hostnames is treated
as a cloned image, not as one device.

## App profiles and posture

`GET /zcc/papi/public/v1/application-profiles?page=N&pageSize=N&deviceType=N`

Each app profile names the ZIA posture profile attached to it, which gives "the posture
this device must pass" through the device's policy name. Read once per device type, and
refreshed at most every 12 hours.

The public API has no per-check pass or fail result for a device. The Posture tab therefore
shows a baseline the program can work out from the device list: the OS release is still
supported, the Client Connector version has no known advisory, and it is at or above the
target version.

## Service status

`GET /zcc/papi/public/v1/downloadServiceStatus` returns a CSV for every device. The columns
are not documented, so they are found by header text. Only `On`, `Off` and `Error` are
accepted as values; anything else is shown as unknown.

## Disable reasons

`GET /zcc/papi/public/v1/downloadDisableReasons?startDate=…&endDate=…` with a `Time-Zone`
header. Dates are sent as `YYYY-MM-DD HH:MM:SS GMT`.

The columns are not documented either. Two layouts are handled: one row per event, or one
row per device with a reason and time column per service. If neither fits, the tab shows the
headers that came back so the parser can be extended. Events are requested for the last 30
days and kept for 180.

## Soft remove

`POST /zcc/papi/public/v1/removeDevices` with `{"osType": n, "udids": [...]}`, in batches of
100 per OS type, following the request shape in Zscaler's public Go and Python SDKs.

- Only devices that are cleanup candidates at that moment are accepted.
- A batch is recorded as sent only when the API confirms it. A failed batch stays in the
  candidate list and nothing is sent twice.
- The run stops at the first 401 or 403.
- A soft-removed device moves to Removal Pending and is removed at its next check-in. A
  device that never checks in again stays in Removal Pending.
- `forceRemoveDevices` is never called.

## Checked against a live tenant (2026-12-15)

Read-only run on a production-cloud lab tenant with about 1,260 device records:

- `getDevices` returned every record in one page of 5000; the pull took about 3 seconds.
- `application-profiles` works at the path above and returns the attached posture profile.
- The service status export parsed as it came (23 columns, one row per device record).
- The disable reasons export has the columns `User`, `UDID`, `Platform`, `Service`,
  `Disable Time`, `Disable Reason`: one row per event.
- The registration state for a device waiting to be removed is spelled `Remove pending` by
  the API (the portal shows "Removal Pending"). Both are accepted.
- Some Windows 11 records carry no release or build in `os_version`
  (`Microsoft Windows 11 Pro;64 bit;amd64`). They are shown as "release not reported".

## Still to confirm

1. The time format in the disable reasons export: the lab tenant had no events in the window.
2. The exact success response of `removeDevices`: the live run was read-only.
3. Paging on a tenant with more than 5000 records, and on the other clouds.
