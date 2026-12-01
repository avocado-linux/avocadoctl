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
   (pass) or `deadline_seconds` have passed since the first check (fail). The
   failure reason is the first condition that did not hold at the last check.
5. On a pass it runs the manifest's `commit` actions, records `verified` and
   clears the marker. On a failure it runs the manifest's `rollback` actions,
   records `rolled_back`, clears the marker and reboots.

Conditions, all optional but at least one required:

| Key | Meaning |
|-----|---------|
| `units` | Each unit must report `active` to `systemctl is-active`. Names are non-empty, with no whitespace or `/`. |
| `commands` | Each argument vector must exit 0. A command that runs longer than 30 seconds is killed with its process group and counts as a failure. Each needs a non-empty program. |
| `network` | `none` (default) or `default-route`. `default-route` needs an up default route in `/proc/net/route` or `/proc/net/ipv6_route`. |
| `settle_seconds` | Wait before the first check. Default 10. Must be below `deadline_seconds`. |
| `deadline_seconds` | Time allowed for all conditions to hold. Default 300, between 30 and 3600. |

A bundle outside these bounds is refused at apply time, so a mistaken value is
a refused update and not a rolled-back good one.

The gate enforces its own deadline. The shipped unit sets `TimeoutStartSec=7800`
only as a backstop: it is above the longest run the bounds allow (a settle delay
below 3600 seconds, a deadline of 3600 seconds and one 30 second command limit),
so systemd never cuts off a gate that is still deciding.

Exit status of `update health-check`: 0 when nothing was pending, the update is
not in a trial, the gate verified, or the update was rolled back; 1 for
`commit_failed`, `failed_no_rollback` and `rollback_failed`.

A gate that rolled back but found no `rollback` actions in the marker cannot
move the boot target, so it does not reboot. It records `failed_no_rollback`
and clears the marker.

### Refusal during the trial

While the marker is in the `trial` phase, `update` refuses to apply another OS
update (both the file and the streamed paths) until the running OS commits or
rolls back. A second update would overwrite the slot a rollback needs. An
unreadable marker is reported as a warning and is not treated as a trial.

### Garbage collection

`avocadoctl` garbage collection keeps the runtime named by a pending marker and
the runtime recorded as `previous_runtime_id`, which a rollback returns to,
whatever the retention setting says.

## Marker phases

The pending-update marker carries a `phase` field.

| Phase | Set when | Meaning at the next boot |
|-------|----------|--------------------------|
| `writing` | Before any artifact is written | The write was interrupted if the booted OS does not match the update; the pass records `interrupted` and clears the marker without a rollback. |
| `activated` | Just before the first write that activates the boot slot (and the phase of any marker that predates phases) | The slot may be live. A mismatch rolls back. A match commits, or enters the trial when the marker carries `health` and the gate unit is enabled. |
| `trial` | By the boot pass, when the new OS matches and the gate applies | `update health-check` decides. The boot pass leaves a `trial` marker alone. |
| `rejected` | A streamed bundle failed whole-stream authentication and the rollback could not be completed in the same process | The next boot rolls back whatever the identity check says, and records the reason `stream digest mismatch`. |

A phase written by a newer `avocadoctl` that this build does not know is acted
on as `activated`, the behavior every marker had before phases existed.

`rejected` comes from the sdboot-ab streaming path. There the boot file write
is the activation, so a stream whose digest does not match the signed targets
entry has already left a bootable slot. The rollback actions run in the same
process, never the activate or commit actions. When they succeed the marker is
cleared and `rolled_back` is recorded. When the manifest has no rollback
actions or they fail, the marker is promoted to `rejected` and the outcome is
recorded as `failed_no_rollback` or `rollback_failed`. On pointer loaders the
activate actions have not run at that point, so the marker is dropped.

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

Text output lists `Outcome`, then `Reason`, `Note`, `Build ID`,
`Previous slot` and `New slot` when present, then `Recorded at (unix)`. With no
record the command prints `no update outcome recorded` (JSON: `{"outcome":
null}`); an unreadable file is an error that names the file.

| Outcome | Meaning |
|---------|---------|
| `verified` | The update committed. `note` is `gate unavailable` or `no conditions` when no health trial ran. |
| `commit_failed` | The conditions held (or none applied) but a commit action failed. The marker is cleared anyway; `reason` carries the error. |
| `rolled_back` | The update was undone and the boot target moved; the device rebooted. `reason` is the failing condition, `booted OS does not match the pending update`, or `stream digest mismatch`. |
| `rollback_failed` | The rollback actions failed. `reason` carries the error. |
| `interrupted` | The update was interrupted while writing, before the slot was activated. |
| `failed_no_rollback` | The update failed but the marker had no rollback actions, so the boot target did not move. |

The JSON object also carries `format_version`, `recorded_at_unix` and the
`boot_id` of the boot that recorded it.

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
a `Type=oneshot` unit that runs `/usr/bin/avocadoctl update health-check`
after `multi-user.target` and `avocadoctl.socket`, is skipped in the initrd
(`ConditionPathExists=!/etc/initrd-release`) and is wanted by
`multi-user.target`.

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
