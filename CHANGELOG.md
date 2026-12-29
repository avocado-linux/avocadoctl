# Changelog

Notable changes to `avocadoctl`, newest first.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions
follow [semantic versioning](https://semver.org/spec/v2.0.0.html), where the
public interface is the CLI and the varlink API, not the Rust API.

Started at 0.12.0. For 0.11.1 and earlier, see the annotated tags and `git log`.

## [Unreleased]

### Added

- **Runtime health trial, rejected runtimes and runtime outcomes.** A runtime
  manifest may carry `health`, with the same conditions as an OS bundle. An
  extension-only update (or `runtime activate`) that declares it no longer ends
  at the symlink flip: the pending-update marker is written first with
  `kind` runtime and phase `trial`, the active runtime is switched, and
  `avocado-update-health.service` judges the new runtime with no reboot. A pass
  records `verified`; a failure re-activates the previous runtime and refreshes
  the extensions, and records `rolled_back` with the failing condition. An
  extension refresh that fails after the switch fails the trial the same way,
  with the reason `extension refresh failed: <error>`. A
  previous runtime that is gone records `failed_no_rollback` and keeps the
  trial runtime, and a failed re-activation records `rollback_failed`. A
  runtime without `health` activates as before, and so does one activated when
  the gate unit is not enabled (the outcome notes the gate was unavailable).
  While a runtime trial is open, another runtime and any OS update are
  refused, a runtime that declares `health` is refused during an OS trial, and
  garbage collection keeps the trial and previous runtimes. A runtime the
  device rolled back, or whose rollback failed, is recorded in
  `rejected-runtimes.json` under `runtimes_dir` (newest 32 kept; an unreadable
  file counts as empty and never blocks an update). An update, `runtime
  activate` or `runtime add --manifest` for a rejected runtime is refused with
  the new `RuntimeRejected` varlink error on the `Runtimes` interface, which
  names the runtime and the reason; activating the already-active runtime stays
  a no-op. `avocadoctl runtime reject <id> [--reason]` records a rejection by
  hand, for a fault found after the gate passed, and warns when the runtime is
  active without switching it; `avocadoctl runtime unreject <id>` clears one,
  even after the runtime was garbage collected. `avocadoctl runtime list`
  marks rejected runtimes with `rejected`. The outcome record gains optional
  `kind` (`os` or `runtime`), `runtime_id` and `previous_runtime_id`, and the
  new `rejected` outcome; a record that carries them has `format_version` 2,
  and an OS record is written as before. `avocadoctl update status` shows a
  trial in progress and the rejected runtimes beside the last outcome.
  A `_deployment_id` string in the signed top-level `targets.json` is kept with
  the update and returned as `deployment_id` in both the trial and the outcome.
- **Update downloads give up on a stalled link.** A name lookup, connect, request
  or download that makes no progress for 60 s now fails instead of hanging and
  holding the update lock. It limits the gap between reads, not the total time,
  and a partial image download resumes on the next attempt. An OS bundle
  streamed to partitions cannot resume, so its download may stall for 5 minutes
  before it fails.
- **Reboot policy for OS updates.** The new `reboot` setting under
  `[avocado.update]` takes `auto` or `manual` and defaults to `auto`, which
  keeps today's behavior (`reboot = "auto"`). With `reboot = "manual"`,
  `avocadoctl` applies the OS update and leaves the reboot to the operator: the
  device keeps running, and `avocadoctl status` prints
  `Reboot pending: <name> <version> (<short id>)`. The setting is read from the
  configuration file when an OS update or an activation runs, not when the
  daemon starts, so a confext that adds the file, changes the value or removes
  the key takes effect with no daemon restart; a missing file or key means
  `auto`. It is read before the download and again right before the reboot
  decision, and `manual` in either read defers. A value other than `auto` or
  `manual` does not stop the configuration from loading: the update proceeds and
  is decided as `manual`, with an error that names `reboot` and the allowed
  values in the daemon journal, while the health check, the daemon and the boot
  pass still run. A file that cannot be read or parsed stops a command or the
  daemon at startup; one that breaks while the daemon runs is decided as
  `manual`.
  `avocadoctl runtime add --url` and `avocadoctl runtime activate` take
  `--reboot` and `--no-reboot` (mutually exclusive) to override the setting for
  one command; `runtime add --manifest` rejects both flags as a usage error.
  With neither flag, when stdin and stdout are both terminals and the output is
  not `--output json`, the command asks `Reboot now? [y/N]` (an empty answer
  means no). The prompt appears under `auto` and under `manual`; `auto` reboots
  by itself only when there is no terminal. Without a terminal the setting
  decides and stdin is never read; the daemon never prompts. A declined reboot
  (`--no-reboot`, no at the prompt, or a deferral by `manual`) is remembered for
  that update: applying the same runtime again with no flag, as an agent does
  when the update is offered again, does not reboot under `auto`, also while
  the confext that says `manual` is unmerged. `--reboot` ends it, and a yes at
  a later prompt reboots. A prompt that gets no answer, because the terminal is
  gone or its input ended, records nothing. An unusable `reboot` value is not
  remembered. Nothing is held back while a prompt is open: the same update
  offered again in that time follows the setting and can reboot the device. A
  no that cannot be recorded, because another request holds the update lock for
  several seconds or the pending-update marker cannot be written, is an error
  and a non-zero exit. The flags and the prompt reach the daemon through the new optional
  `reboot` input of `AddFromUrl` and `Activate`: `--reboot` sends `true`,
  `--no-reboot` sends `false`, and a command that will ask sends `false` with
  the new optional `promptFollows`. On no it applies the pending runtime again
  with `false`. On yes it runs `reboot` in the `avocadoctl` process itself, so
  that process needs the privilege to reboot, and a reboot that fails is an
  error and a non-zero exit. An old daemon ignores the inputs and an old client
  omits them. When the reply carries `rebootRequired`, which reflects
  what that call did, the command prints
  `OS update applied. A reboot is pending; reboot to activate the new OS.`,
  and with `--output json` the result gains `"rebootRequired": true` only when
  it is true. With `--output json`, stdout holds exactly one JSON document, for
  example `{"status":"ok","rebootRequired":true}`; unprefixed streamed messages
  go to stderr. The line is printed whenever the reply carries `rebootRequired`
  and the command did not ask, so with `--reboot`, or under `auto`, it appears
  although the daemon has already requested the reboot. While a reboot is
  pending, adding a runtime from a TUF URL or a manifest or activating any
  other runtime is refused with `RebootPending`, the active runtime included;
  with nothing pending, activating the active runtime is still a no-op.
  Re-applying the pending runtime, from a URL or with `activate`, writes no OS
  image and then follows the reboot setting and any earlier declined reboot:
  when those defer, or with `--no-reboot`, it reports that a reboot is
  required; otherwise, or with `--reboot`, it reboots now. That holds when the
  pending runtime is also the active one. Adding the pending runtime again from
  a manifest only reports in text that a reboot is required, never reboots, and
  prints `{"status":"ok"}` with `--output json`, because the `AddFromManifest`
  reply has no `rebootRequired`. `runtime remove` of the pending runtime or of
  the one it replaces, which a rollback restores, is refused with
  `RebootPending` as well. The check runs under the update lock. The runtime
  list marks the pending entry, and `avocadoctl status` prints the pending line
  even when no runtime is active. An update that was activated but never named
  its runtime is shown as `Reboot pending: an OS update` once no apply is
  running, and refuses other runtimes the same way. If that marker was written
  by the running boot and carries rollback actions, the apply that wrote it
  will never finish: the next extension merge, add or activation rolls it back
  and goes on. Nothing reboots, since the device still runs the previous slot.
  A rollback that fails keeps the marker as `rejected`, which the next boot
  rolls back; until then a merge, add or activation tries again, an add or
  activation is answered with the error, `avocadoctl refresh` prints it, and
  `status` and `runtime list` show it (`rollbackFailed` on each entry of the
  JSON list). `runtime list` also shows a pending update that names no runtime
  (`rebootPending` on each entry of the JSON list). An extension merge (`avocadoctl refresh` or an add from
  a manifest) before the reboot leaves a deferred update alone and logs one
  line, to the journal and the varlink stream, that names the update id and the
  boot that applied it. The pending-update marker gains an optional
  `applied_boot_id`, written when it becomes `activated`, and the merge-time
  boot pass skips an `activated` marker whose `applied_boot_id` is the running
  boot. A marker without the field is decided as before, and an older
  `avocadoctl` ignores the field. It also gains an optional `reboot_deferred`
  for the remembered deferral. A configuration file that holds only
  `[avocado.update]` now loads, with every other setting at its default. This
  holds from this release: an older `avocadoctl` refuses a file that has no
  `[avocado.ext]` table and exits at startup, so a confext for an image whose
  OS carries an older `avocadoctl` must also carry `[avocado.ext]`. In the
  varlink Runtimes interface, `AddFromUrl` and `Activate` replies gain
  `rebootRequired`, `List` gains `rebootPending`, `Runtime` gains
  `pendingReboot`, and the new typed error `RebootPending (runtime: string)`
  carries the pending runtime, empty when the update never named one. Every new
  field is optional, so older clients keep working. A client that waits for the
  device to reboot after an update must read `rebootRequired`, because under
  `reboot = "manual"` the device stays up.

### Fixed

- **A refresh during a running apply no longer deletes its marker.** An
  extension merge took the `writing` marker of an apply that was still running
  for an interrupted one and removed it, which failed the apply. The merge now
  leaves the marker alone while the apply holds the update lock.
- **OS updates with `stream_os_to_partition` no longer fail.** The bundle is not
  downloaded in this mode, but the update still required it in `images/` and
  failed with `1 image(s) missing after staging` before it wrote a partition.
- **Extensions merge when `spot_hashes.json` is lost and the OS bundle in
  `images/` is missing or damaged.** The full check that replaces a lost
  `spot_hashes.json` also checked the bundle, which a streamed or skipped OS
  update does not store, so no extension was merged.

## [0.16.0] - 2026-12-22

### Added

- **TUF root rotation on the device.** Before `timestamp.json`, every update
  now fetches `metadata/<N+1>.root.json` until none is left (403, 404 and 410
  mean none). Each new root must be exactly version N+1 and carry a threshold
  of root-role signatures from the previous root and from itself; it is stored
  atomically, and expiry is checked on the root the walk ends on. A next root
  that cannot be fetched or does not verify stops the walk with a warning and
  the update continues under the newest verified root, so a device whose
  provisioned root does not start the repository's chain keeps updating. When
  a rotation keeps the timestamp and snapshot keys, the trusted-version floor
  moves with the root, including across a pass that fails or is interrupted
  after the rotation. Root bodies are capped at 1 MiB (#65).
- **The system CA store is trusted for update fetches.** Every update fetch
  (TUF metadata and targets) trusts the bundled Mozilla roots plus the system
  store (honours `SSL_CERT_FILE` and `SSL_CERT_DIR`), so a Connect served with
  a private CA works once the CA is in the image's trust store. A missing or
  broken system store only warns; devices on public-CA endpoints are
  unaffected (#51).
- **OS update health gate and outcome record.** A bundle whose `update` section
  carries `health` (units, commands, a default-route check, a settle delay and
  a deadline) is no longer committed at the first merge. The boot pass moves
  the pending-update marker to a `trial` phase and the new
  `avocado-update-health.service` runs `avocadoctl update health-check`, which
  commits when every condition holds at the same check and rolls back and
  reboots when the deadline passes. The unit ships in `systemd/`; the image
  recipe must install, list and enable it, and an image that does not falls
  back to the old commit. The marker gains `phase` (`writing`, `activated`,
  `trial`, `rejected`); every new field is optional, so an older `avocadoctl`
  still reads it. Every terminal decision is recorded in
  `last-update-outcome.json` and printed by `avocadoctl update status`
  (`verified`, `commit_failed`, `rolled_back`, `rollback_failed`,
  `interrupted`, `failed_no_rollback`). While a trial is running, applying
  another OS update is refused, and garbage collection keeps the runtime a
  rollback returns to. The first update to a gated `avocadoctl` is ungated,
  because the older `avocadoctl` applying it drops `health`. A Jetson manifest
  must not add `health` until `nvbootctrl verify` is out of the BSP `on_merge`
  entries and in a `commit` action. See `docs/features/update-health-gate.md`.
- **`verify_written` update setting.** Under `[avocado.update]`, default
  `true`. Every slot write is flushed and read back, and compared with the
  artifact's sha256, before the slot is activated. It costs one extra read of
  every artifact; set it to `false` to skip it.
- **`expiry` and `versions` update settings.** Both live under `[avocado.update]`
  and default to `warn`, so an existing device keeps updating. `expiry` takes
  `enforce-timestamp` (refuse an expired `timestamp.json`; an expired
  `snapshot.json`, `targets.json` or delegated file only warns), `warn` (log
  expired metadata and continue) or `off` (no expiry check). `versions` takes
  `enforce` (refuse a metadata version lower than the one last trusted) or
  `warn` (log and continue). The versions an update accepted are kept in
  `metadata/trusted-versions.json` under `runtimes_dir`
  (`/var/lib/avocado/metadata/trusted-versions.json` by default); an unreadable
  store is reported and rewritten, and never blocks an update. The store keeps
  the highest version seen for each role, so an older repository accepted under
  `versions = "warn"` does not lower it; delete the file to reset it. The store
  also records the sha256 of the `root.json` it was accepted under, and a
  different root (avocado-conn rewrites it on a claim) starts a new baseline.
  `enforce` needs a repository whose metadata versions never decrease, across
  deployments as well as within one. A producer that signs each deployment's
  metadata from version 1 again, or numbers timestamp refreshes with a counter
  that a new deployment restarts, makes `enforce` refuse a legitimate
  deployment whenever the device has already seen a higher number; `warn` only
  logs it. Under `enforce-timestamp` the expiry check is skipped, with a
  warning, when the system clock reads earlier than the last recorded update or
  the root metadata's modification time, because expiry cannot be judged
  against a clock known to be wrong. An expired repository passes while the
  clock is wrong.

### Changed

- **Update fetches offer post-quantum key exchange.** TLS for update fetches
  now runs on aws-lc-rs instead of ring, and its key exchange offers the hybrid
  `X25519MLKEM768` group first, keeping X25519 for servers without ML-KEM.
  ring is no longer in the dependency graph. Fetches no longer reuse pooled
  connections, so a socket dropped by NAT cannot hang the next update while it
  holds the update lock (#51, #65).
- **TUF keytypes are data.** One key of a type this build does not know no
  longer makes `root.json`, or a targets file with delegations, fail to parse.
  Keys this build cannot use (anything but Ed25519 today) are skipped and
  logged, and a role is met by `threshold` distinct usable keys. When a walked
  root has keys an older `avocadoctl` cannot parse, `root.json` gets a copy
  without them and the exact signed bytes go to `metadata/root.signed.json`,
  so a device rolled back to an older build on its other slot keeps updating.
  This build cannot verify ML-DSA: a root that needs an ML-DSA key to meet its
  threshold is refused with a warning and the device stays on its current
  root (#65).
- **A failed commit rolls the update back.** A commit action that failed was
  only logged: the new runtime was activated and the marker cleared, and a few
  boots later the bootloader reverted the uncommitted slot, bringing up the old
  OS with the new runtime's extensions. A failed commit, on the boot path and
  in the health gate, now restores the previous runtime and reboots when the
  boot target moved, and the outcome record carries the note `commit failed`.
  The commit actions are tried up to three times, two seconds apart, so a
  transient NVRAM error does not roll back a good OS. On efibootmgr a
  BootOrder promotion is undone when a later commit action fails, and a failed
  undo is reported in the error. `commit_failed` remains a valid outcome for
  records written by earlier releases (#53).
- **Health gate and OS apply hardening.** The gate's deadline now counts from
  the start of `update health-check`, settle delay included, and no unit probe
  or command runs past it: each one's 30 second limit is cut to the time left,
  and a probe or command that runs out of time is killed with its process
  group and waited for at most 5 seconds. `deadline_seconds` must be at least
  30 more than `settle_seconds`. A bundle may declare at most 16 health units
  and 16 commands; unit names use the same rule stone applies (its character
  set, at most 255 characters, no leading `@`), and a template unit with no
  instance (`getty@.service`, `getty@`) is refused.
  `default-route` ignores rows flagged as reject routes: on IPv4 that is
  unreachable and prohibit, and a blackhole default is told apart by the `*`
  the kernel prints for a route with no output device; on IPv6 the reject routes and null-entry rows. The
  `RuntimeMaxSec=7800` backstop covers the gate's checks but not the
  manifest's commit and rollback actions, which have no time limit.
  `update health-check` prints its decision and exits 1 when the reboot after a
  rollback fails or when the pending-update marker cannot be removed; in both
  cases the outcome is recorded first, and a marker that cannot be removed
  stops the reboot, so a rollback cannot loop. The boot pass applies the same
  rule to every marker: a `rejected` marker it cannot remove leaves the device
  running the slot it booted, possibly the rejected one, with an error logged,
  until the base directory is writable again and the device reboots, so the
  boot pass can remove the marker itself (deleting it by hand drops the only
  record that the slot was refused, and no command removes it). Each
  marker now carries an `update_id`
  that every outcome recorded for it repeats; a trial marker whose own update
  already has an outcome is never decided again: only its removal is retried,
  so a committed update is not rolled back and a failed one is not committed.
  A marker that cannot be moved into the trial commits with the note
  `trial unavailable`. A rollback that moved the boot target makes the
  runtime recorded as `previous_runtime_id` active again when it is still on
  disk and the runtime the update promoted is still the active one. A
  `rollback_failed` reason keeps the cause and the rollback error. On the
  streamed path, where boot entries (`file:` targets) are written only after
  the whole-body check, the marker is promoted to `activated` right before the
  first boot entry write, and a failure from there on rolls the update back at once (or
  keeps the marker as `rejected`, with the cause in `reject_reason` for the
  next boot to record), whatever the update strategy is called. With no
  activating write nothing is rolled back: a whole-body digest mismatch drops
  the marker, and any other refusal leaves it in phase `writing`, which the
  next boot records as `interrupted` and removes. An OS update
  is refused while the marker is `activated` (a reboot is pending) and during
  the trial, before the runtime is staged, and a failed
  update no longer removes a runtime directory that existed before it.
- **Streaming an OS bundle needs a signed `bundle_json_sha256`.** With
  `stream_os_to_partition` enabled, a runtime manifest that does not record
  `bundle_json_sha256` is now refused, before any write, with a message naming
  the setting. Runtimes must be built with a current avocado-cli to stream.
  Without `stream_os_to_partition` nothing changes.

### Security

- **Snapshot and targets metadata are linked to their parents.** The snapshot
  must now match the hash and length the timestamp records for it, and the
  targets metadata must match the hash and length the snapshot records for it.
  Delegation entries in the snapshot now need a length as well as a hash.
- **A signature threshold counts distinct public keys.** Signatures from the
  same public key, repeated, count once toward a role's threshold, including
  when the metadata lists that key under more than one key id. A key id is the
  hash of the whole key object, so one public key with an extra field gets a
  second valid id; the count is over the public keys, not the ids.
- **A streamed OS bundle is authenticated before it is activated.** Streaming
  an OS bundle to a partition now verifies the bundle's `bundle.json` against
  the manifest's signed `bundle_json_sha256` before any partition write, refuses
  to stream when the manifest does not record it, and verifies the whole body
  against the signed targets entry before activation.

### Fixed

- **A failed staged OS update no longer leaves its staging directory.** A
  failed staged apply left `.os-update-staging` behind until the next attempt,
  and `runtime gc` does not remove it; on a small `/var` that leftover is the
  space the device was short of. Every return now removes it. A refusal before
  the directory is created never touches it, so a streamed update's spool files
  are kept (#54).
- **Extension merge hooks run in a fixed order, sysusers before tmpfiles.**
  Post-merge hooks were collected in HashMap order, which changed from one
  merge to the next, so `systemd-tmpfiles --create` could run before
  `systemd-sysusers` and fail on users that did not exist yet. Extensions are
  now scanned by merge priority (manifest order), then name, and after
  daemon-reload every `systemd-sysusers` command runs before any
  `systemd-tmpfiles` command, including commands inside a compound hook such
  as `systemd-sysusers; systemctl restart x.service`. Other hooks keep their
  order (#57).
- **EFI slot entries on kernels before 6.13.** These kernels leave `PARTUUID`
  out of partition uevents, so an efibootmgr activation could not find the
  booted disk and failed on a device with no `boot-a`/`boot-b` entries. On
  those kernels a partition's PARTUUID is now read from the GPT entry it was
  created from when the uevent has none, and a PARTUUID found on more than one
  partition is still refused. Kernels from 6.13 on are unchanged.

## [0.15.0] - 2026-11-11

### Added

- **Extension services follow a runtime update.** Units an extension declares
  with `enable_services` (recorded as `AVOCADO_ENABLE_SERVICES`) are now
  managed across an update: units of removed extensions are stopped before the
  unmerge, and after the merge units of changed extensions are restarted and
  units of added extensions started. The result is reconciled with what
  actually merged (skipped extensions, a fallback runtime, HITL mounts). Each
  phase is one `systemctl` transaction, bounded at 60 s; failures are reported
  on the operator channel and do not fail the update. Boot, plain
  `merge`/`refresh` and hooks are unchanged (#49).
- **Direct-boot guests.** A guest booted with `avocado.boot=direct` on its
  kernel command line (the host owns its kernel and disk, no A/B slots) treats
  its OS bundle as satisfied, so an update deploys the runtime and extensions
  without an OS write or reboot. A runtime built for a different
  `AVOCADO_OS_BUILD_ID` than the guest runs is refused (#47).

### Fixed

- **A failed slot activation restores the running slot.** When a later
  activate action failed after an earlier one had already pointed the boot at
  the new slot (e.g. a U-Boot env variable), the pointer was left on a slot no
  update finished activating. On pointer loaders the manifest's rollback
  actions now run against the running slot before the pending marker is
  cleared (#48).
- **Unused OS images are no longer downloaded.** Manifest version 2 lists the
  rootfs, initramfs and kernel as their own targets; the device takes its OS
  from `os_bundle` only, so these are now skipped and logged as "Not used on
  this device" (#47).
- **A failed extension merge hook now reaches the deploy operator.** When an
  `on_merge` / `on_unmerge` hook command exits non-zero, the failure was written
  with `eprintln!` to the device journal alone and never reached the `avocado
  deploy` operator over varlink. The failure is now reported on the operator
  channel as an `[ERROR]` line with the command and its non-zero exit. The merge
  stays non-fatal and the remaining hooks still run, matching today's behavior
  (ENG-2803).

### Security

- **`zstd` 0.13 to 0.14 (`zstd-safe` 8.2.0).** Clears RUSTSEC-2026-0391 and
  RUSTSEC-2026-0395 through RUSTSEC-2026-0406 in `zstd`/`zstd-safe`, and
  RUSTSEC-2026-0410. The OS update decoder API is unchanged.

## [0.14.0] - 2026-10-22

### Fixed

- **OS updates write to the disk the system booted from.** A board with Avocado
  on two media (e.g. an SD card and an NVMe) carries every slot label twice,
  and udev's `/dev/disk/by-partlabel` link could point an update at the other
  disk. Slot partitions are now resolved on the disk holding `/`, followed
  through dm-verity or dm-crypt to the backing partition. A label carried
  twice on the booted disk, or only by another disk, is refused, and the
  partition backing `/` is never written (#41).
- Every slot target, including `file:` targets and the sdboot-ab boot
  partition, is resolved before the pending marker or any byte is written, so
  a refused target no longer leaves a half-written slot behind (#41).
- The integration tests no longer run the host's `systemctl daemon-reload`
  (#42).

## [0.13.0] - 2026-10-06

### Changed

- **A rollback reboots straight into the previous slot.** As soon as a pending
  update fails verification and the marker is cleared, the device reboots,
  before the failed slot's extensions are merged, so a bad image never reaches
  userspace. Previously the failed image kept running until something else
  restarted the device (#36).

### Fixed

- **efibootmgr A/B updates stick.** `commit` moves the verified slot to the head
  of `BootOrder` instead of only writing `BootNext`, which the firmware honours
  for a single boot; a committed update no longer reverts to the old slot on the
  next reboot. A slot entry missing from NVRAM (lost to a firmware
  setup-defaults reset) is recreated rather than failing the update (#36).
- `commit` activates a slot entry whose `LOAD_OPTION_ACTIVE` bit is clear, which
  the firmware's `BootOrder` walk would otherwise skip (#36).
- A failed reboot after a rollback fails the extension merge instead of
  reporting success (#36).
- efibootmgr slot entries are matched by partition on the disk holding the ESP,
  not by label alone, so a stale or same-labelled entry (a second disk, a
  reflashed USB stick) can no longer be committed to or rolled back onto (#37).

## [0.12.0] - 2026-09-15

### Added

- **OS-update `file:` artifact targets.** `apply`/streaming updates can write an
  artifact into a file inside a partition's filesystem (`file:<partlabel>:<path>`,
  e.g. a UKI to `file:efi:EFI/Linux/…`), not only to a whole partition or device
  offset. The write is atomic (temp + fsync + rename over the target) and read
  back by streaming SHA-256, and it streams in bounded chunks so a large boot
  artifact never has to fit in memory.
- **HITL dead-server survival.** A per-extension watchdog probes the NFS server
  (RPC NULL) and, when it is gone, force-unmounts, detaches the sysext/confext
  overlays by syscall, and re-merges the installed extensions so the device
  recovers on its own instead of freezing on the dead mount. When several
  extensions come from one server, one coordinated fallback recovers them all in
  a single pass, serialized by a lock so two watchdogs cannot race the
  unmerge/merge.
- **OTA / merge narration with an extension diff.** Merge and update output is
  now structured English with a `~ updated / + added / = unchanged` diff, merge
  counts, and a one-line `✓`/`✗` result; nudge/fleet updates narrate on-device
  through the daemon journal. Per-command detail moves behind `--verbose`.

### Changed

- **`ext list` lists by name.** Extensions are listed from the active runtime
  manifest by name and version (deduped) rather than by content-addressed image
  UUID; loose `<name>-<version>.raw` dev images are still shown so `list` agrees
  with `enable`. `list` stays a working diagnostic on a device whose manifest
  cannot be read (it warns and falls back to a directory listing).
- **Readable RPC errors.** Non-verbose CLI output humanizes varlink errors
  (`org.avocado.Runtimes.RuntimeNotFound: …` → `Error: Runtime not found (id: …)`);
  `--verbose` still shows the raw debug form.
- After `ext enable`/`disable`, a hint to run `avocadoctl ext refresh` is shown
  in normal output (not only `--verbose`).

### Fixed

- The OS-update pending marker is written before the activating artifact, so on
  a sorting bootloader (highest-versioned UKI wins, where the file write *is* the
  activation) a failure can no longer leave a new OS live with no marker to
  verify or roll back.
- An absent `file:` partlabel is a hard error rather than a silent no-op, so a
  typo (`file:esp` on a board labeled `ESP`) fails loudly instead of rebooting
  onto the old OS.
- `commit` slot actions from the manifest reach the pending marker, so the
  post-boot finalize (e.g. `avocado-bls bless`) runs.
- Device `maj:min` is decoded with the kernel encoding, so a high-minor device
  can no longer alias another and be written to by mistake.
- HITL refresh decodes `/proc/mounts` octal escapes before unmounting, so an
  extension whose name contains a space is actually unmounted.

[Unreleased]: https://github.com/avocado-linux/avocadoctl/compare/v0.16.0...HEAD
[0.16.0]: https://github.com/avocado-linux/avocadoctl/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/avocado-linux/avocadoctl/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/avocado-linux/avocadoctl/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/avocado-linux/avocadoctl/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/avocado-linux/avocadoctl/compare/v0.11.1...v0.12.0
