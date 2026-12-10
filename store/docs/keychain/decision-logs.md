# Decision logs

This file has been added to follow technical decisions over time. Append to the
file when another important decision is taken on the `keychain` package.

---

2025-07-01 Linux Keychain

At this point in time we have decided to integrate with [keybase/go-keychain](https://github.com/keybase/go-keychain)
instead of implementing all of the `dbus` calls ourselves.

The `keybase/go-keychain` library provides:

- Secure cryptographic communication over the `dbus` connection
- Easy to use API

Some of the drawbacks are:

- Relies on a forked archived [keybase/dbus](https://github.com/keybase/dbus) library
- Low contribution activity

In future we might update the [keybase/dbus](https://github.com/keybase/dbus) with
a more up to date and maintained version, such as [godbus/dbus](https://github.com/godbus/dbus).

---

2026-06-30 Eager keychain availability probe

`New` now eagerly verifies the secret service backend is reachable before
returning, so callers learn at construction time and can
`errors.Is(err, keychain.ErrKeychainUnavailable)` to fall back, instead of
failing on the first operation. Previously the failure surfaced lazily, deep
inside the first `Get`/`Save`/`Delete`/`Filter`/`GetAllMetadata` call, which was
awkward for callers (notably in WSL and headless environments).

Decisions:

- The probe uses `org.freedesktop.DBus.NameHasOwner("org.freedesktop.secrets")`
  on the bus daemon object (`conn.BusObject()`) with `FlagNoAutoStart`, **not**
  `Collections()`/`GetProperty` on the service object. `NameHasOwner` is
  answered by `dbus-daemon` itself, so it is activation-free and prompt-free (it
  cannot reach `PromptAndWait`). `Collections()` would auto-activate the backend
  and conflate "unavailable" with "locked" / "no collection".
- One exported sentinel, `ErrKeychainUnavailable`, declared in the
  cross-platform `keychain.go` (mirroring the `ErrNoDefaultCollection`
  precedent), Linux-only behavior, a no-op on macOS/Windows. Two unexported
  causes are wrapped underneath it — `errSessionBusUnavailable` (the session bus
  could not be dialed) and `errNoSecretServiceOwner` (no backend owns the name)
  — kept unexported because no caller branches on the cause today, but wrapped
  (not discarded) so either can be promoted later with zero behavioral change.
- `ErrKeychainUnavailable` is distinct from `ErrNoDefaultCollection`: the probe
  does not assert a collection exists, so a reachable-but-uninitialized keyring
  still passes `New` and surfaces `ErrNoDefaultCollection` lazily on the first
  operation, exactly as before.
- The probe runs through the existing `newService` seam and closes its
  connection immediately, preserving the fresh-connection-per-operation contract
  (`TestKeychainClosesEveryConnection`).
- Trade-off: a D-Bus-activatable backend that is installed but not yet running
  registers no owner, so `NameHasOwner` returns false and `New` reports
  `ErrKeychainUnavailable` even though the first real operation would have
  auto-started it. This is the deliberate price of prompt-safety and eager
  failure, and matches the two target cases (WSL/headless, no keyring daemon).
- Behavioral change: `New` now performs one D-Bus round-trip on Linux where it
  previously did no I/O, and can now fail where it previously deferred the
  failure to the first operation.

---

2026-07-01 New takes a context

`New` (and the `docker-pass` `PassStore` helper that wraps it) now take a
`context.Context` as their first argument, replacing the `context.Background()`
the eager availability probe used internally.

- Rationale: the probe issues a D-Bus round-trip; the caller should own its
  cancellation and deadline rather than the library imposing a fixed internal
  timeout. The previously added internal 5s cap and the `availabilityProbeTimeout`
  constant are removed — a caller that wants a hard ceiling on `New` passes a
  context with a deadline (`context.WithTimeout`). The session bus dial inside
  `newService` remains non-ctx-aware, so `ctx` bounds the `NameHasOwner` call,
  not the dial.
- `ctx` governs construction only; `New` does not retain it for later store
  operations. On macOS/Windows the probe is a no-op and `ctx` is unused.
- This is a **breaking API change** (the earlier "signature unchanged" decision
  above is superseded). It is deliberate; the module version is bumped to
  reflect it. In-repo callers updated: `PassStore`, `store/keychain/cmd`.

---

2026-07-01 ctx-aware, no-autolaunch dial + short default probe timeout

Follow-up to the two entries above, making the probe fast and the dial honor the
context. These changes touch the shared `newService`/`kc.NewService` path, so
every store operation (not only the probe) benefits.

- **No autolaunch.** `kc.NewService` now dials with
  `dbus.SessionBusPrivateNoAutoStartup` instead of `dbus.ConnectSessionBus`.
  `ConnectSessionBus` resolves the address with `autolaunch=true`, which on a
  host with no `DBUS_SESSION_BUS_ADDRESS` (exactly the WSL/headless target case)
  execs `dbus-launch` — slow, and a side effect (it spawns a bus). The probe's
  whole point is to *detect* an absent bus, so launching one is wrong. With
  no-autostartup the missing-bus case now fails fast with `ErrNoSessionBus`.
  `NewService` performs the `Auth`+`Hello` handshake itself, which
  `ConnectSessionBus` previously did.
- **Socket pre-check.** Before dialing, `NewService` resolves the
  `unix:path=` endpoint from `DBUS_SESSION_BUS_ADDRESS` and `os.Stat`s it,
  returning `ErrNoSessionBus` immediately if it is missing (abstract/tcp
  addresses and an unset address fall through to a normal dial). This is a fast
  path with a clearer error; the unix dial would also have failed fast.
- **ctx-aware dial.** `newService` takes a `context.Context` passed to godbus via
  `dbus.WithContext`. godbus closes the connection when that ctx is Done, which
  bounds `Auth`/`Hello`/`NameHasOwner`. The raw socket dial inside godbus is still
  not ctx-aware, but a unix dial fails immediately when the socket is missing or
  unaccepting, and the pre-dial stat covers the stale-address case.
  - The **probe** (via `New`) passes its ctx straight through, so construction is
    bounded and cancellable — the point of the probe.
  - **Store operations** dial via `operationService`, which wraps the operation's
    ctx in `context.WithoutCancel` before handing it to `newService`. Because
    godbus closes the connection on ctx-Done, binding the connection's lifetime to
    the operation's ctx would tear a fresh connection down the instant the ctx was
    cancelled — including the common, legitimate case of a best-effort cleanup
    `Delete` called with an already-cancelled context (Go's `t.Context()` in test
    cleanup is exactly this). macOS/Windows do not abort an in-flight operation on
    ctx cancellation, so detaching cancellation here keeps behavior consistent
    across platforms. ctx values are preserved.
- **Short default probe timeout, reinstated.** The internal cap removed in the
  entry above is back as `defaultProbeTimeout` (2s, down from the original 5s),
  but applied **only when the caller's `ctx` has no deadline**. A caller-supplied
  deadline always wins, so this keeps `New` responsive for callers passing
  `context.Background()` (e.g. `store/keychain/cmd`) without taking ownership of
  cancellation away from callers who want it. This supersedes the "no internal
  timeout" decision above.
- `Delete` and `Save`, which previously ignored their `context.Context`, now
  thread it into the dial (via `operationService`) like the other operations.

---

2026-08-25 Locked collections fail fast with ErrCollectionLocked; unlock prompt bounded

On headless Linux hosts with SSH key-only logins, PAM has no password to
auto-unlock the login keyring, so the collection is locked after every
keyring-daemon restart. The store reacted to a locked collection by calling
Service.Unlock and waiting on the prompt. The failures surfaced as opaque
strings ("failed to prompt: prompt dismissed", "prompt timed out") that
callers could not classify, and the wait was a hardcoded 30 seconds.

Decisions:

- One exported sentinel, `ErrCollectionLocked`, declared in the cross-platform
  `keychain.go` like `ErrKeychainUnavailable` and `ErrNoDefaultCollection`.
  Every path that fails because the collection stayed locked wraps it: the
  up-front unlock in `ensureCollectionUnlocked` (which names the collection),
  the re-unlock in `withRelockRetry`, and a collection still locked after the
  bounded retries. The prompt failure is kept as the wrapped cause. No
  exported prompt-dismissed or prompt-timeout sentinels; those stay unexported
  causes, the same pattern as `errSessionBusUnavailable`.
- The prompt wait is bounded by the operation's context. `PromptAndWait`,
  `Unlock`, `LockItems`, `CreateItem` and `DeleteItem` now take a ctx. Store
  operations pass their original ctx, not the `context.WithoutCancel`
  connection ctx, so a caller deadline bounds the wait for the user while
  in-flight D-Bus calls stay protected from teardown. The internal 30s cap
  remains as an upper bound and is created once outside the receive loop;
  previously any unrelated bus signal reset it. A null prompt returns before
  the ctx check, so cleanup calls with cancelled contexts still work on
  passwordless keyrings.
- Nothing else was added. Rejected: prompter-presence probes (the
  `org.gnome.keyring.SystemPrompter` name is activatable but unstartable on
  headless hosts with gcr installed, and KWallet/KeePassXC never own it, so a
  probe misclassifies in both directions), password callbacks and
  master-password unlock via the gnome-only
  `InternalUnsupportedGuiltRiddenInterface`, TTY prompting in the library, and
  a lock check in `New` (lock state is per-operation and mutable). The caller
  detects `ErrCollectionLocked` with `errors.Is` and owns the remediation
  message. A locked collection must not be treated as unavailable; falling
  back to another store would split credentials across stores.
- Validated live on an Ubuntu 24.04 VM: a headless locked operation fails in
  about 15ms with "prompt dismissed" (gnome-keyring dismisses immediately when
  no prompter can start), and an answered prompt on a display still works. To
  prove the caller's deadline is honored, a test probe with a deliberately
  short 2 second context deadline aborted an unanswered prompt at 2 seconds.
  Nothing changes for callers without a deadline: they still get the 30 second
  cap, and gnome-keyring itself never times a prompt out. A new
  `ubuntu-24-gnome-keyring-locked` CI target runs
  `TestKeychainLiveLockedCollection` against a password-protected keyring with
  the collection locked.

---

2026-12-08 One Secret Service connection per store

### Problem

The Linux store opened a new D-Bus connection and a new session for every operation. The backend sees each connection as a new client (#648). This caused two problems:

- KeePassXC asked for access again on every read.
- A process that polls the store made the daemon track a stream of short-lived clients.

### Decisions

Connection and session:

- A store keeps one connection and one session. It opens (dials) them on first use. This replaces the earlier contract of a fresh connection for each operation.
- The availability probe still uses its own short-lived connection.
- The connection closes after 30 seconds without an operation.

Concurrency:

- Operations on a store run one at a time.
- A caller that waits for the lock stops when its ctx is done. The caller gets the error of the context, not `ErrCollectionLocked`.
- The lock is a channel that holds one token. A caller that stops waiting leaves nothing behind. A mutex needed a helper goroutine for each waiting caller, and that goroutine stayed until the lock was free.

Timeouts:

- Dialling a connection without a deadline limits the D-Bus handshake to 2 seconds.
- Dropping a connection limits the session close to 1 second.
- Both run while the store holds its lock.

`Filter`:

- `Filter` lists items, releases the lock to run the pattern of the caller, then takes the lock again to read.
- An item path is only valid for the backend process and the collection that listed it. If the owner or the collection changed before the read, `Filter` lists again and keeps the IDs that the pattern already matched.
- `Filter` checks that the collection is unlocked before it reads.

Prompts:

- If a wait for a prompt gives up, the store does not call `Prompt.Dismiss`. The backend keeps the prompt on screen, as it did before.

### Why the store does not dismiss a prompt

Each backend reacts differently to `Prompt.Dismiss`:

- gnome-keyring 46.1 and 50.0: Dismissing a visible unlock prompt aborts the daemon. This locks the keyring for every application. On 46.1 the abort message is `gkd-secret-unlock.c:243:perform_next_unlock: assertion failed: (!self->current)`.
- gnome-keyring 51.1: The daemon does not abort, but the prompt stays on screen.
- KeePassXC 2.7.6 and kwalletd5 5.115: `Dismiss` only emits `Completed`. The dialog stays open.

### How the store detects a restarted backend

The session dies when the backend restarts, so a kept connection must notice a restart. Error names cannot tell a restart apart from a deleted item. These are the errors that each backend returns:

| Case | gnome-keyring 46.1 | KeePassXC 2.7.6 | kwalletd5 5.115 |
|---|---|---|---|
| Read of a deleted item | `DBus.Error.UnknownMethod` | `DBus.Error.UnknownObject` | `DBus.Error.UnknownObject` |
| `GetSecret` with a dead session | `Secret.Error.NoSession` | `Secret.Error.NoSession` | `DBus.Error.UnknownObject` |
| `CreateItem` with a dead session | `Secret.Error.NoSession` | prompt dismissed | `QtDBus.Error.InvalidObjectPath` |

The store uses the owner of the bus name instead:

1. When the store dials, it records the unique bus name that owns `org.freedesktop.secrets`.
2. Before each operation, the store compares the recorded name with the current owner.
3. If the owner is different, the backend restarted. The store dials again.

Errors for a missing object go to the caller. They do not drop the connection.

### Why `Filter` resolves items again

Measured on kwalletd5 5.115 with three items:

- kwalletd5 numbers its items again when it starts. After a restart between the list and the read, the path listed for one item named another item. `Filter` returned that value under the wrong ID.
- kwalletd5 answers `GetSecret` on a locked wallet with an empty value and no error. When the wallet locked between the list and the read, `Filter` returned an empty value for every item.

### Validation

Environment: Ubuntu 24.04 VM with KeePassXC 2.7.6, gnome-keyring 46.1 and kwalletd5 5.115.

- Four reads of one item, 5 seconds apart, cost one KeePassXC prompt instead of four.
- Reads 40 seconds apart cost one prompt each.
- Reads from separate stores in one process cost one prompt each.
- 45 stores, created one per second and never closed, held 29 connections.

### Follow-up

Add a configurable or longer idle timeout for long-lived applications.

---
