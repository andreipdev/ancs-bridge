# Architecture

## Why ANCS, and not Phone Link's notifications?

Windows can already show iPhone notifications through Phone Link. An earlier version of this
project read Phone Link's Windows toasts with the `UserNotificationListener` API. It worked for
reading, but had three problems:
- It only saw what Phone Link chose to show.
- It missed everything while Phone Link stalled, which happens.
- **Removing a toast never cleared the alert on the iPhone.** This was tested.

Phone Link itself gets the notifications from the iPhone over Bluetooth LE using Apple's
**ANCS** (Apple Notification Center Service). ANCS is built into iOS, and any bonded accessory
can subscribe to it. It reports each notification as it's added, modified or removed. It lets
the accessory fetch the text, and it can perform the notification's negative action
("Clear"). This project talks ANCS directly, so it reads everything iOS shares and can really
clear alerts.

ANCS in one paragraph: the iPhone (the GATT server) exposes three characteristics.
- **Notification Source** (notify): 8-byte events: Added, Modified or Removed, with flags,
  category, count and a 32-bit UID.
- **Control Point** (write): Get Notification Attributes, Get App Attributes, or Perform
  Notification Action for a UID.
- **Data Source** (notify): the answers, possibly fragmented.

When a client subscribes, iOS replays everything currently in Notification Center, flagged
`PreExisting`. UIDs are only valid within one session.

## Processes and files

```
agent ── ancsbridge.exe ── \\.\pipe\ancsbridge-<SID> ──> ancsbridged.exe ── BLE ──> iPhone
                                                          ├─ IPC server (4 pipe threads)
                                                          ├─ engine thread (everything else)
                                                          ├─ store: data\queue.journal
                                                          └─ transport (WinRT)
```

| Thing | Where |
|---|---|
| Build output | `build\bin\ancsbridged.exe`, `build\bin\ancsbridge.exe` |
| Installed | `dist\` (copied by `scripts\Install.ps1`, so a rebuild never fights a running exe) |
| Runtime data | `data\` next to `dist\`: `queue.journal`, `hmac.key`, `config.json`, `service.log`, `service.log.1`, `audit.log` |

- **`ancsbridged.exe`** is an unpackaged Win32 process with `/SUBSYSTEM:WINDOWS`: no window, no
  console, no tray icon. It runs one instance per user, enforced by the mutex
  `Local\ancsbridge-<SID>`. A hidden window receives `WM_QUERYENDSESSION` / `WM_ENDSESSION`
  (flush and exit) and `WM_POWERBROADCAST` (restart the session on resume). Its arguments are
  for tests only:
  - `--data-dir`
  - `--fake-phone <scenario>`: offline simulated iPhone; no Bluetooth code runs.
  - `--instance <suffix>`: a private mutex and pipe name.
  - `--stderr-log`
- **`ancsbridge.exe`** parses arguments, sends one request, prints the response line and exits
  with its exit code. It reads no files and never starts the service.

**Why unpackaged Win32?** Unpackaged desktop apps can use the WinRT Bluetooth APIs without a
manifest or a consent prompt. A UWP or packaged app would add consent flows, lifecycle limits
and redirected AppData, and nothing in this design needs them. The cost: the process isn't
sandboxed, so "no network" is enforced by the build audit, and by Windows only if you add the
firewall rules.

**Start it through Task Scheduler.** If you launch the service from a tool running inside a
packaged (MSIX) app, it may inherit that app's package identity and be denied Bluetooth. The
install script registers a per-user task (`AncsBridge`) and starts it with
`Start-ScheduledTask`, so the service always runs as a plain desktop process of the user.
- Triggers: at logon, plus a repetition every 15 minutes. `MultipleInstances = IgnoreNew`
  makes the repetition a watchdog that does nothing while the service runs.
- Settings: no time limit, 3 restarts on failure, allowed on battery.

## IPC

- **Pipe:** `\\.\pipe\ancsbridge-<user SID>`, created with `PIPE_REJECT_REMOTE_CLIENTS` and at
  most 4 instances. Its security descriptor is `D:P(A;;GA;;;<user SID>)(A;;GA;;;SY)`, with no
  Everyone and no ALL APPLICATION PACKAGES, so other users and AppContainer processes can't
  open it.
- **Checks:** the server impersonates each client and compares its token user SID with its own.
  The client checks the server process's user SID (`GetNamedPipeServerProcessId`) before
  sending anything.
- **Request frame:** u32 LE length (1..65536), then UTF-8 JSON
  `{"v":2,"command":"read","opts":{"max":"200"}}`.
- **Response frame:** u32 LE length (up to 4 MiB), i32 LE exit code, then the exact line the
  CLI prints.
- **Limits:** one request per connection. The client allows 2 s to connect and 20 s for the
  reply.

The trust boundary is the Windows user account: the pipe can't tell your agent from any other
program running as you.

## Transport sequence

`transport/` is the only code that touches Bluetooth. It manages the link by itself and
reports to the engine. Code comments refer to these steps.

1. **Find the device.** Watch bonded LE devices
   (`BluetoothLEDevice::GetDeviceSelectorFromPairingState(true)`). A candidate is paired and
   its cached GATT database contains the ANCS service. If `config.deviceId` is set, only that
   device counts. Otherwise exactly one candidate is chosen automatically; more than one gives
   `device_ambiguous`.
2. **Hold the link.** `BluetoothLEDevice::FromIdAsync`, `GattSession::FromDeviceIdAsync`,
   `MaintainConnection(true)`: Windows reconnects by itself whenever the phone is in range. The
   state is `waiting` until connected.
3. **Discover.** Find the ANCS service, cached first, then uncached with an 8 s timeout. Open it
   with `OpenAsync(SharedReadAndWrite)`, so no other app gets locked out. Get the three
   characteristics with `ProtectionLevel(EncryptionRequired)`. A missing service gives
   `ancs_missing`, retried on `GattServicesChanged` and every 30 s.
4. **Subscribe.** Wait 600 ms after connecting, so iOS can finish encryption. Optionally reset
   the Notification Source CCCD. Attach handlers, subscribe Data Source and then Notification
   Source, and verify with an uncached CCCD read. The state becomes `subscribed`.
5. **Disconnect.** Go back to `waiting`. Windows reconnects; continue at step 3.
6. **GATT database change,** or `E_ABORT` / `RO_E_CLOSED` / `ERROR_CANCELLED` from any GATT
   call: drop every GATT object and rediscover, backing off 1, 2, 5, 15, then 30 s.
7. **Radio off** or adapter missing: `radio_off`, re-checked on radio events and every 30 s.
8. **Stop.** Unsubscribe both CCCDs, `MaintainConnection(false)`, close everything.

Optional (`solicit-advert`): publish an advertisement soliciting the ANCS service, which some
accessories use to wake a locked phone.

## Engine: sessions, ingest, catch-up

**Threading.** The engine is single-threaded. Every request and every transport callback is
posted to one event loop. Time comes from an injected clock, which lets the whole engine run
against a fake phone and fake time in the tests.

**Sessions.** Each transition to `subscribed` starts a new session, and UID bindings from older
sessions become stale.
- **One command at a time.** One Control Point command is in flight at once, with a 5 s
  timeout, one retry, and a session restart after three consecutive timeouts.
- **Priority:** dismissal first, then new notifications, then catch-up.
- **Response checks.** The response assembler checks every fragment against what was asked:
  the command, the UID, and each attribute ID. Foreign or corrupt responses are counted and
  discarded. That's what happens when another ANCS client (Phone Link) shares the link.
- **Probe.** After 120 s without traffic, an uncached CCCD read checks the subscription. If it
  fails twice, the link is marked `stalled` and the session restarts.

**Per event.**

| Event | Action |
|---|---|
| Added | Fetch the bundle id, title (128 bytes), subtitle (128), message (512), date, and the negative-action label if there is one. Fetch the app's display name once per session. Build the item. |
| Modified | Fetch again. Same content: update the flags. Different: create a new item that `supersedes` the old one. |
| Removed | Mark the bound item `removed` (`cleared_on_phone`, or `dismissed_by_bridge` after our own action). **The stored text stays** until ack or expiry. |

**Building an item, in memory, before anything is stored.**
1. Validate the bundle id (`[A-Za-z0-9._-]{1,155}`).
2. Filter:
   - `blocked-bundle-ids` are dropped.
   - In `synthetic` mode, only items containing the marker are kept.
   - With `all-apps` off, only `allowed-bundle-ids` are kept.
   - Everything dropped is only counted.
3. Compute the content tag: HMAC-SHA256 with the local key over the bundle id, the raw date,
   title, subtitle and message.
4. Redact: normalise first, stripping bidi, zero-width and tag characters. Then:
   - If the text looks like a verification code or credential, hide that field and set its
     `...Hidden` flag.
   - Mask long numbers as `[number]`, code-like tokens as `[code]`, links as `[link]` and
     emails as `[email]`.
   - Truncate.
5. Overwrite the raw strings in memory and release them. **Raw text never reaches disk or a
   log.**

**Stable keys and catch-up.**
- `key` is an HMAC of the content tag plus an ordinal (how many earlier items share that tag).
  The same notification gets the same key in every session and after a restart.
- When a `PreExisting` notification arrives, it is matched to a stored item by content tag and
  re-bound to the new UID. Without a match it becomes a new item with `preExisting: true`.
- Catch-up is complete after 1.5 s without pre-existing events and no pending fetches, capped
  at 60 s. At most 200 pre-existing alerts are fetched per session, newest first; the rest are
  counted in `catchupSkipped`.
- When catch-up completes cleanly, items that were live before but didn't come back are marked
  `gone_at_reconnect`.
- If a reconnect brings no notifications at all while older items exist, nothing is marked
  gone (`catchup_empty`); those items show `live: unknown`.

ANCS has no history. An alert that arrives **and** is cleared while the phone is out of range
was never offered, and can't be recovered.

## Queue store

- **Format:** `queue.journal` is an append-only file. Each record holds a length, type, CRC-32
  and payload. The payload is `CryptProtectData` (user scope) over UTF-8 JSON.
  - Record types: item snapshot, key/value (counters, session id), item drop.
- **Durability:** append, `FlushFileBuffers`, then acknowledge. A torn tail is cut at the last
  good record. Compaction rewrites the file through `ReplaceFileW`.
- **`hmac.key`:** 32 random bytes, DPAPI-protected. It signs keys, content tags, handles and
  confirm tokens.
- **Ack:** wipes the app name, title, subtitle, preview and label, and keeps a tombstone (key,
  tag, binding, timestamps). The tombstone stops a still-present notification from being
  queued again at the next reconnect.
- **Retention:**
  - Unacked items older than `retention-hours` (default 72), or beyond `max-unacked` (default
    2000), become tombstones and are counted as `expiredUnread`.
  - Tombstones are deleted 7 days after they were last seen.
- **Delivery:** `read` is a peek; delivery is at-least-once; `key` makes processing idempotent.
- **What DPAPI protects:** user-scope DPAPI protects against other accounts and offline disk
  reading. It does not protect against a program running as the same user.

## Dismissal path

A handle is `h2.<payload>.<HMAC>`. The payload holds the item's seq, a prefix of its content
tag, a tag of its bundle id and the time it was issued. Handles live `handle-ttl` seconds.

| Step | `prepare-dismiss` | `dismiss` | Failure |
|---|---|---|---|
| 1 Handle signature, format, age | yes | yes | `handle_invalid`, `handle_expired` |
| 2 Item exists, tags match | yes | yes | `alert_not_found`, `handle_mismatch` |
| 3 Configuration gates | yes | yes | `dismiss_disabled`, `dismiss_not_permitted`, `rate_limited` |
| 4 Item bound to a UID in the current session, link ready | yes | yes | `alert_not_live`, `link_not_ready` |
| 5 **Fresh fetch from the iPhone** of that UID; recompute the content tag | yes | yes | `alert_not_found`; `handle_mismatch` (app, date or content changed) |
| 6 Confirm token | issue | check if given | `confirmation_invalid`, `confirmation_expired` |
| 7 One Control Point write: Perform Notification Action, negative | - | yes | `action_failed`, `bluetooth_error` |
| 8 Wait up to 5 s for the Removed event for that UID | - | yes | `removal_not_verified` (never retried automatically) |
| 9 Mark the item dismissed, write the `audit.log` line | - | yes | |

The configuration gates, first failing one wins:
- `dismiss` is `disabled`.
- `synthetic-only` and the item has no marker.
- The iPhone offers no negative action. This is an integrity check, not policy.
- The bundle id is in `protected-bundle-ids` (if configured).
- The label is not in `allowed-negative-labels` (if configured).
- The hourly or daily limit is reached (if configured).

There is no built-in policy beyond these. There's no bulk clear, no positive action, and no
code path that writes anything to the iPhone other than the three ANCS commands.

## Logging

- **`service.log`:** one line per event: ISO time, event code, up to three integers. The logger
  interface accepts only an event enum and integers, so text can't be logged by mistake.
  Capped at 1 MB with one rotation.
- **`audit.log`:** one line per dismissal attempt: time, key, bundle id, outcome and reason.

## No network

Neither executable may import a networking DLL, and no source file may reference a networking
API (WinRT `Windows.Networking`/`Windows.Web`, Winsock, WinHTTP, WinINet, URL monikers,
`HttpClient`). `scripts\Audit-NoNetwork.ps1` checks both. It runs at the end of `build.cmd`.

## Coexistence with Phone Link

Phone Link is another ANCS client for the same iPhone. Two clients on one link race each other:
Control Point responses arrive on a shared Data Source, and one client can reset the other's
subscription. The bridge survives sharing, because it validates every response, re-subscribes
and counts contention in `status.link.contention`. It isn't designed for it, though, which is
why the README asks you to turn Phone Link off. Keep the Bluetooth pairing; the bridge reuses
it.

## Tests

| Suite | What |
|---|---|
| `ancs` | Wire codec against the specification's byte layouts, fragment assembly, keys and handles |
| `store` | Journal format, torn tails, compaction, DPAPI, config validation |
| `engine` | The whole engine against `FakePhone` with fake time: ingest, catch-up, reconnects, dismissal, policy, JSON shapes |
| `transport` | The transport controller against a fake WinRT backend; every header compiled stand-alone |
| `service` | Event loop, pipe security, framing, and the real `ancsbridged.exe` against the fake phone |
| `cli` | Argument parsing and output, against a fake pipe server |
| `test-e2e.ps1` | Install-free end-to-end: the real service and CLI with `--fake-phone`, on a private instance |

Nothing in the test suites touches a real Bluetooth device.
