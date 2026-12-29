# OS update health gate

An OS update used to be committed as soon as the booted OS matched the update
(identity check at the first extension merge). A new OS that booted but could
not do its job was kept. The health gate defers the commit: the new OS is
committed only after the conditions the update declared hold, and rolled back
when they do not.

A bundle with no `health` section behaves as before: the first merge commits
it. The gate stays dormant until a bundle carries `health` and the image
enables `avocado-update-health.service`.

## How it works

1. The bundle's `update.health` section is validated when the update is
   applied, before any artifact is written, and copied into the pending-update
   marker (`pending-update.json` under the base directory).
2. After the reboot, the boot pass of `avocadoctl` (run at extension merge, in
   the initrd and again on the real root) checks the identity of the booted OS
   against the marker.
   - With `health` in the marker and the gate unit enabled, the pass does not
     commit. It promotes the new runtime and moves the marker to the `trial`
     phase. The loader's own retry counter keeps running, so a slot that does
     not boot still falls back by itself.
   - With `health` in the marker and the gate unit not enabled, the pass
     commits as before and records the outcome with the note
     `gate unavailable`.
   - With no `health` in the marker, the pass commits as before. A marker
     already in `trial` that carries no conditions is committed on the real
     root with the note `no conditions`.
3. `avocado-update-health.service` runs `avocadoctl update health-check` on the
   real root. The command does nothing in the initrd and does nothing unless
   the marker is in the `trial` phase.
4. The command waits `settle_seconds` once, then checks every condition. It
   re-checks every 5 seconds until all conditions hold at the same check
   (pass) or `deadline_seconds` have passed since the command started (fail).
   Both durations count from the start of the command, so the settle delay is
   part of the deadline. The failure reason is the first condition that did
   not hold at the last check.
5. On a pass it runs the manifest's `commit` actions, records `verified` and
   clears the marker. On a failure it runs the manifest's `rollback` actions,
   records `rolled_back`, clears the marker and reboots. When the rollback
   moved the boot target, the marker records a `previous_runtime_id` that is
   still on disk, and the runtime this update promoted is still the active one,
   the previous runtime is made active again before the reboot. A runtime
   activated after the update (a runtime-only update) is left active.

Every marker written by this `avocadoctl` carries an `update_id`, unique to the
apply that wrote it, and every outcome recorded for that marker carries the
same id. A `trial` marker whose own update (same `update_id`, build ID and
slot) already has an outcome recorded is one whose decision ran while its
removal did not. `update health-check` does not decide again: a committed
update is never rolled back and a failed one is never committed. It only
retries removing the marker, and reboots only after a `rolled_back` recorded in
this same boot. An outcome of an earlier update of the same build and slot
never matches, nor does a marker without an `update_id`. The boot pass applies
the same rule to a `trial` marker: it only removes it, so a power cut between
the gate's `rolled_back` record and the marker removal costs no second reboot
and does not replace the gate's reason. When the boot pass
cannot rewrite the marker into the trial, it commits as an image without the
gate would and records the note `trial unavailable`.

Conditions, all optional but at least one required:

| Key | Meaning |
|-----|---------|
| `units` | At most 16. Each unit must report `active` to `systemctl is-active`. Names use only letters, digits and `: - _ . @ \` (the backslash for systemd-escaped names), are at most 255 characters and do not start with `@`, the same rule stone applies. A template with no instance (`getty@.service`, or `getty@`, which systemctl reads as `getty@.service`) is refused, because `systemctl` cannot report its state. A `Type=oneshot` unit reads `active` only with `RemainAfterExit=yes`; without it the unit is `inactive` once it has run, the condition never holds, and a healthy update is rolled back. |
| `commands` | At most 16. Each argument vector must exit 0. A command that runs longer than 30 seconds, or past the deadline, is killed with its process group and counts as a failure; the reason names its full argument vector. Each needs a non-empty program. An argument vector is executed directly, with no shell, as root, with the gate unit's environment (systemd's default `PATH`), working directory `/`, stdin from `/dev/null`, and stdout and stderr in the unit's journal. A program named without a slash is looked up on that `PATH`. |
| `network` | `none` (default) or `default-route`. `default-route` needs a default route in `/proc/net/route` or `/proc/net/ipv6_route` that is up and not flagged as a reject route (`RTF_REJECT`, 0x0200). On IPv4 the kernel sets that flag only for unreachable and prohibit routes; a blackhole default carries no flag but is printed with `*` for its output device, and a route with no output device does not count. On IPv6 the reject routes (unreachable, prohibit, blackhole) and the kernel's null-entry rows are ignored. `/proc/net/route` lists only the main routing table, so a default route kept only in another policy table does not count. |
| `settle_seconds` | Wait before the first check. Default 10. `deadline_seconds` must be at least 30 more, so the first check has one command limit to run in. |
| `deadline_seconds` | Time allowed for all conditions to hold, counted from the start of the command and including the settle delay. Default 300, between 30 and 3600, and at least `settle_seconds` + 30. |

A bundle outside these bounds is refused at apply time, so a mistaken value is
a refused update and not a rolled-back good one.

A key under `health` that this `avocadoctl` does not know is refused at apply
time too, and the message names it: a newer stone that added a condition would
otherwise get a commit on the subset of conditions this build understands.
Release the health-aware `avocadoctl` first. The marker is not checked this
way, because the new slot's `avocadoctl` reads it after the reboot and can be
older than the one that wrote it.

Do not use `systemctl is-system-running` as a health command. The gate is a
`Type=exec` unit wanted by `multi-user.target`, so the manager still reports
`starting` while any other unit's start job is pending, and `degraded` once any
unit has failed. The answer depends on when the command runs, so it fails a
healthy update as readily as it passes a broken one, and a healthy update is
rolled back. Check the units you care about with `units`, or with a command
that tests them directly.

The gate enforces its own deadline: no unit probe or command starts once the
deadline is spent, and each one's 30 second limit is cut to the time left, so a
check never runs past the deadline. A probe or command that runs out of time is
killed with its process group; it is waited for at most 5 seconds and is then
left behind with a warning. The gate's own checks therefore end within the
deadline (at most 3600 seconds, settle included) plus that 5 second wait.

The shipped unit sets `RuntimeMaxSec=7800` as a backstop for those checks,
far above their bound. It does not bound the manifest's `commit` and `rollback`
slot actions that follow: this change puts no time limit on them, so a hung
slot action is stopped only by that limit, before the outcome is recorded and
the marker removed, and the next boot finds the `trial` marker again.

Exit status of `update health-check`: 0 when nothing was pending, the update is
not in a trial, the gate verified, or the update was rolled back (a failed commit action rolls back too, after
the commit actions were tried three times, two seconds apart); 1 for
`failed_no_rollback` and `rollback_failed`, when the reboot
after a rollback failed, and when the pending-update marker could not be
removed. In the last two cases the outcome is already recorded. A marker that
cannot be removed also stops the reboot: the next boot would roll back again.
The boot pass applies the same rule, with no exception (see Marker phases).
The command prints its decision as one line, on
stdout when it exits 0 and on stderr when it exits 1 or the marker is
unreadable.

Only one `update health-check` runs at a time, so a manual run while the unit is
polling cannot race it into committing and rolling back the same slot. The
second run holds no lock, prints `another health check is running` and exits 1.
The lock is `.health-gate.lock` in the base directory, separate from the update
lock that garbage collection takes.

A gate that rolled back but found no `rollback` actions in the marker cannot
move the boot target, so it does not reboot. It records `failed_no_rollback`
and clears the marker.

### Refusal during the trial

While the marker is in the `trial` phase, `update` refuses to apply another OS
update (both the file and the streamed paths) until the running OS commits or
rolls back. A second update would overwrite the slot a rollback needs. The
refusal comes before the new runtime is staged, and a failed update only
removes a runtime directory that it created itself. An unreadable marker is
reported as a warning and is not treated as a trial.

### Garbage collection

`avocadoctl` garbage collection keeps the runtime named by a pending marker and
the runtime recorded as `previous_runtime_id`, which a rollback returns to,
whatever the retention setting says. `runtime remove` refuses both runtimes
while a trial is open.

## Runtime trials

A runtime manifest can carry the same `health` section. When such a runtime
needs no OS change, it is put on trial without a reboot:

1. The marker is written with `kind` `runtime` and phase `trial`, and the active
   runtime is switched.
2. The extensions are refreshed, which stops, restarts and starts the services
   that differ between the two runtimes.
3. When the refresh returns, whether it succeeded or failed,
   `avocado-update-health.service` is started. It is not started earlier,
   because until then the services of the replaced runtime are still running and
   the gate would judge those. A refresh that failed can leave them running
   too, so its error is first stored in the marker (`reject_reason`) and the
   gate fails the trial on it without checking any condition. The recorded
   `reason` is `extension refresh failed: <error>`. If the error cannot be
   stored, the gate is not started and the trial stays open.
4. On a pass the gate records `verified`. On a failure it makes the previous
   runtime active again, refreshes the extensions and their services the same
   way, and records `rolled_back`. No slot action runs and nothing reboots.

If `avocadoctl` stops between the switch and the gate start, the trial stays
open. The gate decides it after the next boot. Adding or activating the same
runtime again before that refreshes the extensions and then starts the gate.
If the active runtime was never switched, the retry only starts the gate, which
records `interrupted`; add or activate the runtime again after that.
The same request while the refresh or the gate is still running changes
nothing.

While a runtime trial is open, another runtime and any OS update are refused. A
runtime that declares `health` is also refused during an OS trial. An OS update
that waits on its reboot refuses other runtimes, but applying its own runtime
again is allowed, `health` or not. When the gate
unit is not enabled, the runtime is activated without a trial and `verified` is
recorded with the note `gate unavailable`.

### Rejected runtimes

A runtime whose update ended in `rolled_back`, `rollback_failed` or
`failed_no_rollback` is stored in `rejected-runtimes.json` under the base
directory, except when only a commit action failed. Adding or activating it
again is refused with the `RuntimeRejected` varlink error, unless it is the
active runtime.

```bash
avocadoctl runtime reject <id> --reason "camera check failed"
avocadoctl runtime unreject <id>
```

`runtime reject` stores a runtime by hand and records the outcome `rejected`. It
does not switch the active runtime. `runtime unreject` removes the entry. Both
edit files under the base directory and work without the daemon.

## Marker phases

The pending-update marker carries a `phase` field.

| Phase | Set when | Meaning at the next boot |
|-------|----------|--------------------------|
| `writing` | Before any artifact is written | The write was interrupted, whatever the booted OS: nothing was activated, so a build ID that matches the update does not make it a commit. The pass records `interrupted` and clears the marker without a rollback. While the apply that wrote it still runs, an extension merge leaves it alone. |
| `activated` | Just before the first write that activates the boot slot (and the phase of any marker that predates phases). While a marker is `activated` any other add or activate, and the removal of the pending runtime or of the one it replaces, is refused with `RebootPending` until the reboot; re-applying the pending runtime writes nothing. The marker also records `applied_boot_id`, the boot that wrote it, so an extension merge in that same boot leaves the update alone. The exception is an abandoned apply (below), which is rolled back in that boot. | The slot may be live. A mismatch rolls back. A match commits, or enters the trial when the marker carries `health` and the gate unit is enabled. |
| `trial` | By the boot pass, when the new OS matches and the gate applies, or by the activation of a runtime that declares `health` (`kind` is then `runtime`) | `update health-check` decides. The boot pass leaves a `trial` marker alone. |
| `rejected` | A streamed bundle was refused after an activating write and the rollback could not be completed, or the marker could not be removed, in the same process; or the rollback of an abandoned apply failed | The next boot rolls back whatever the identity check says, and records the marker's `reject_reason`. |

An apply that fails or dies after activating its slot, before it names its
runtime, is abandoned. In the boot that wrote its marker, and when the marker has
rollback actions, the next extension merge, add or activation runs them once no
apply holds the update lock. Nothing reboots, since the device still runs the
previous slot, and the outcome is `rolled_back` with the reason `update activated
its slot but did not complete`. When the rollback fails the marker becomes
`rejected` and the outcome `rollback_failed`. The next merge, add or activation
tries again, and the next boot rolls back. Until then `status` and `runtime list`
show the failure.

A phase written by a newer `avocadoctl` that this build does not know is acted
on as `activated`, the behavior every marker had before phases existed.

`rejected` comes from the streamed path. A boot-file (`file:`) target write is
the activation on a sorting loader, whatever the bundle's update strategy is
called. Boot entries are spooled during the stream and written only after the
whole-body check, with the marker promoted to `activated` just before the first
one, so a stream refused before that has activated nothing. One case still
leaves a bootable slot: a boot entry write that fails after the promotion. The
rollback actions then run in the same process, never the activate or commit
actions.
When they succeed `rolled_back` is recorded and then the marker is cleared. When
the manifest has no rollback actions or they fail, or the marker cannot be
removed, the marker is promoted to `rejected` and the outcome is recorded as
`failed_no_rollback`, `rollback_failed` or `rolled_back`. With no activating
write nothing is rolled back. A whole-body digest mismatch then drops the
marker. Any other refusal before activation (an artifact hash mismatch, a bad
archive entry, a read error, a missing artifact) leaves the marker in phase
`writing`. The next boot, still on the previous slot, finds that the booted OS
does not match, records `interrupted` and removes the marker without a
rollback.

A `rejected` marker carries `reject_reason`, the cause the refusing apply knew
(`stream digest mismatch`, or `boot entry write failed after activation:
<error>`), and the next boot records that reason. A rejected marker written by
an older `avocadoctl` has none and is recorded as `stream digest mismatch`.

A boot pass that cannot remove the marker never reboots, whatever the marker's
phase: every later boot would find the marker, roll back and reboot again. It
records the outcome first, logs that the marker could not be removed, and
stays up on the slot it booted. For a `rejected` marker that can be the
rejected slot itself, which then keeps running content the stream check
refused until someone acts. No `avocadoctl` command removes the marker, and
deleting `pending-update.json` by hand is not a safe fix: the marker is the only
record that the slot was refused, so removing it while the rejected slot runs
and the rollback had failed or had no actions leaves the device booting that
slot with nothing to roll it back. Restore write access to the base directory
(`/var/lib/avocado` by default) first, then reboot: the boot pass can then run
the rollback actions and remove the marker itself. `update status` reads the
marker only to show an open trial, so while a rejected slot runs it can still
show the outcome of an earlier update; check for `pending-update.json` under
the base directory instead.

## Outcome record and `update status`

Every terminal decision writes `last-update-outcome.json` under the base
directory (`/var/lib/avocado` by default) before it clears the marker or
reboots. The file is written through a temporary file, fsync and rename, so a
reader never sees half a record. Recording is best effort: a failure to write
is reported on stderr and never changes the commit or rollback decision.

```bash
avocadoctl update status           # text
avocadoctl --output json update status    # one JSON object
```

Text output lists `Outcome`, then `Reason`, `Note`, `Build ID`, `Runtime ID`,
`Previous slot` and `New slot` when present, then `Recorded at (unix)`. With no
record the command prints `no update outcome recorded` (JSON: `{"outcome":
null}`); an unreadable file is an error that names the file.

| Outcome | Meaning |
|---------|---------|
| `verified` | The update committed. `note` is `gate unavailable`, `trial unavailable` or `no conditions` when no health trial ran. |
| `commit_failed` | Written by earlier releases when a commit action failed after the conditions held. A failed commit now rolls back and records `rolled_back` with the note `commit failed`. |
| `rolled_back` | The update was undone and the boot target moved; the device rebooted (a streamed refusal rolls back in the running OS and does not reboot). `reason` is the failing condition, `commit failed: <error>` (with the note `commit failed`), `booted OS does not match the pending update`, `stream digest mismatch`, `stream refused after an activating write: <error>`, or `update activated its slot but did not complete` (an abandoned apply, which does not reboot). For a runtime trial, the previous runtime is active again and nothing rebooted; `reason` is the failing condition or `extension refresh failed: <error>`. |
| `rollback_failed` | The rollback actions failed, or for a runtime trial the previous runtime could not be activated or its extensions could not be refreshed. `reason` is `<why the rollback started>; rollback failed: <error>`. |
| `interrupted` | The update was interrupted while writing, before the slot was activated. For a runtime trial, the trial runtime was not the active one when the gate ran, so its health was not judged. |
| `failed_no_rollback` | The update failed but the marker had no rollback actions, so the boot target did not move. For a runtime trial, the previous runtime is not on disk or there was none, so the trial runtime stays active. |
| `rejected` | An operator ran `runtime reject`. `reason` is the `--reason` text, or `rejected by operator`. |

The JSON object also carries `format_version`, `recorded_at_unix`, the
`boot_id` of the boot that recorded it, and the `update_id` of the marker it
was recorded for. A `gate unavailable` record of a runtime and a `rejected`
record have no marker, so each gets a new `update_id` of its own. A record that
names a runtime also carries `kind` (`os` or `runtime`), `runtime_id` and
`previous_runtime_id`.

When the signed `targets.json` of the update has a top-level `_deployment_id`
string, the marker keeps it and the record carries it as `deployment_id`, so the
server can match the outcome with the deployment that caused it. The key is
absent for an update whose metadata has no such field and for an activation or
rejection made on the device. A second deployment of a runtime that is already
in its trial, or waiting on a reboot, does not replace it.

While a trial is open, the text output adds `Trial: runtime <id> (update <id>,
<kind>)` and the JSON object adds `trial` with `runtime_id`, `update_id`,
`kind` and, when the marker has one, `deployment_id`, beside the outcome of the
update before it. For an OS trial
`runtime_id` is the runtime the boot pass promoted. Rejected runtimes are
listed as `Rejected: <id> - <reason>` lines, or under `rejected` in the JSON.

## `verify_written`

```toml
[avocado.update]
verify_written = true   # default
```

With `verify_written` on, every write to a partition or an offset is followed
by a device cache flush and a read-back of the written bytes, compared with the
artifact's sha256, before the slot is activated. A short medium or a mismatch
fails the update before the boot target moves.

The cost is one extra read of every artifact written, so an update takes
longer in proportion to the size of the OS artifacts and the read speed of the
medium. Set it to `false` to skip the flush and the read-back. Nothing else in
the update changes. The measured cost on eMMC and SD is still owed (below), so
this guide gives no number.

## The unit and the recipe

The unit ships in this repository as `systemd/avocado-update-health.service`:
a `Type=exec` unit that runs `/usr/bin/avocadoctl update health-check`
after `avocadoctl.socket`, is skipped in the initrd
(`ConditionPathExists=!/etc/initrd-release`) and is wanted by
`multi-user.target`. Its default dependencies order it after `sysinit.target`,
which is after the real-root boot pass. It is deliberately not ordered after
`multi-user.target`: an application unit that hangs in its start job would keep
the target pending, the gate would never start, and a slot that booted but
cannot do its job would stay in `trial`. The settle delay and the deadline
absorb units that are still starting.

It is `Type=exec` and not `Type=oneshot` because a target gains an implicit
`After=` on every unit it wants unless the two are already ordered. A oneshot
start job lasts the whole run, so `multi-user.target` would wait for the gate:
on a trial boot the target would not be reached until the gate decides, and a
`units` entry ordered `After=multi-user.target` could not start before the
deadline, which rolls back a healthy update. A `Type=exec` start job ends once
the process is executed, so the gate runs beside the target. `RuntimeMaxSec`
takes the place of `TimeoutStartSec`, which no longer bounds anything once the
start job is done, and caps the run.

Nothing in this repository installs it. The meta-avocado `avocadoctl` recipe
must:

- install it from `${S}/systemd` into the system unit directory;
- list it in `SYSTEMD_SERVICE`;
- list it in `FILES`;
- enable it, so `systemctl is-enabled avocado-update-health.service` succeeds.

The boot pass uses exactly that `is-enabled` probe to decide whether the image
can run the gate. An image that does not enable the unit falls back to the old
commit and records the `gate unavailable` note, so a device never waits for a
gate that will not run.

## First update to a gated avocadoctl is ungated

The gate protects an update only when the `avocadoctl` that applies the update
already knows `health`. An older `avocadoctl` drops the `health` section when it
writes the marker, so the first update to a gated `avocadoctl` is ungated, and
nothing on the device says so. The booted new OS has the gate, but the marker
that crossed the reboot has no conditions. Look for it in `update status`:
that first update shows `verified` and the commit is the immediate one.

The marker crosses `avocadoctl` versions safely: every new field is optional,
existing names do not change, and a missing `phase` reads as `activated`.

## Known limits

The boot pass promotes the update's runtime when the trial starts, so the
active runtime already names it while the gate is still deciding. A device
agent reports the active runtime when it connects, and Avocado Connect marks a
deployment's device as applied, and can complete the deployment, once the
reported runtime matches. A gate rollback minutes later restores the previous
runtime, but the deployment stays shown as applied while the device runs the
previous one. Closing this needs the device to report the trial, so the cloud
waits for the commit; that is a follow-up, not part of this change.

## Integrator checklist

- [ ] Install and enable `avocado-update-health.service` in the image (recipe
      steps above). Check with `systemctl is-enabled`.
- [ ] Tegra: add a `commit` action that runs `nvbootctrl verify` to every Tegra
      manifest, and remove `nvbootctrl verify` from the BSP extensions'
      `on_merge` entries in the same release. `on_merge` runs at every merge,
      so a Jetson manifest must not add `health` before those `on_merge`
      entries are gone: the first merge after the reboot would mark the slot
      good, and the gate would decide nothing.
- [ ] Add the capability test in meta-avocado. It is not part of `avocadoctl`.
      It should fail when a manifest with an `update` section has no
      `rollback`, or has `rollback` without `commit`, unless the board states
      explicitly that it has no automatic recovery.
- [ ] Add a per-board `health` section. Start with QEMU x86-64, where QEMU can
      stand in for hardware, and move to other boards once each has been
      measured.
- [ ] Release the `avocadoctl` that knows `health` first, and let boards opt in
      with `health` only in a later update, because of the first-update
      behavior above.

## Measurements still owed

None of these has been taken on hardware yet. Until they are, treat the
related behavior as unmeasured:

- The Jetson R39.2 retry counter: how many failed boots the loader allows
  before it falls back, and whether `nvbootctrl verify` as a commit action
  clears it.
- The read-back time with `verify_written = true` on eMMC and on SD, for a
  realistic OS artifact.
- U-Boot environment redundancy: whether the environment write that arms or
  clears a trial survives a power cut on a board with a single environment copy.
