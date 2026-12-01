# update-interop fixture

A TUF repository produced by avocado-cli's real publishing code, used by the
`interop_fixture_*` tests in `src/update.rs` to prove that avocadoctl accepts
what avocado-cli actually writes (not only what the in-tree test harness
builds).

- Generated from avocado-cli commit `e6626d6`.
- Generation time (fixed): `2026-11-30T12:00:00Z`. `clock.txt` holds the Unix
  time the tests use as "now": one day after generation, inside the metadata's
  validity.
- `root.json` is the trust anchor the device already holds; the tests copy it
  into the base directory's `metadata/`. Everything else is served over HTTP.

Regenerate with, from the avocado-cli checkout:

```sh
AVOCADO_WRITE_UPDATE_FIXTURE=<dir> cargo test interop_fixture_
```

then replace the contents of this directory with `<dir>`.

Never hand-edit these files. They are signed and hashed, so an edit either
breaks the chain or silently stops testing what avocado-cli emits. Regenerate
instead, and record the new avocado-cli commit above.
