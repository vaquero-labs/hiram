# Move a stopped OrcaWorker home to Hiram

Use the same OS, account and filesystem for the old and new homes. Inventory
each service and site separately. Find the directory containing the old
`data/journal.sqlite3` and `data/worker.lock`. For a container, first restore
a complete stopped home on local storage with the original ownership and
release pack. A socket or a running volume alone is insufficient.

1. Stop admissions. Finish or cancel pending jobs with the original worker.
   Reconcile uncertain results and ACKs by their original key and digest.
   Disable automatic restarts and stop the supervisor. Keep a separate
   recovery copy, the old executable and the original deployment pins.
2. Build Hiram with `make build`. Choose an unused destination. The new home
   can already contain an independent CAM installation. Its Orca directory
   must be absent. Keep the legacy home and backups outside Git.
3. Run a dry run. Review the authority, number of jobs, paths and pin hashes.
   The tool inspects a private copy of the database, without submitting jobs
   or starting the engine. Verify the new worker digest independently.
   Inspect any service environment files separately. The tool prints the
   mapping without copying secrets to its output.

```sh
old="$HOME/.orcaworker"
export HIRAM_HOME="$HOME/.hiram"
worker="$PWD/target/release/hiram-orca"
"$worker" migrate --from "$old" --dry-run
"$worker" migrate --from "$old" --apply
```

The tool requires private, same-owner directories. It holds the original
writer lock, verifies a staged copy, then atomically exchanges the old root
with a marker file. The original tree stays under
`$HIRAM_HOME/.orca-migration/backup`. It includes the old executable when
present. Never launch a worker against that backup. The old path blocks
accidental service restarts. The new home gets its own socket at startup.
The tool checks every job by lookup, hashes the receipt and fetches each
unexpired artifact before enabling startup. It never reserializes a receipt.

If interrupted, stop both services and repeat the same `--apply` with the
same build. Leave the migration directory and marker in place. A missing
journal, changed inventory or mismatched authority requires investigation.
Before admitting work, check the new installation and update service
definitions, client settings and approved pins. Never copy a live WAL.

| Previous setting | Hiram setting or location |
| --- | --- |
| `ORCA_WORKER_HOME` | `HIRAM_HOME` points to the common root. Worker files now live in `orca/`. |
| `ORCA_WORKER_ROOT` | Use `HIRAM_HOME` for the installation and `HIRAM_ORCA_SOURCE_ROOT` only for a checkout. |
| `ORCA_WORKER_CLI`, `ORCA_WORKER_CLI_SHA256`, `ORCA_WORKER_PROFILES` | `HIRAM_ORCA_CLI`, `HIRAM_ORCA_CLI_SHA256`, `HIRAM_ORCA_PROFILES` |
| `ORCA_WORKER_SHA256`, `ORCA_PACK_SHA256`, `ORCA_PROFILES_SHA256` | Approve `HIRAM_ORCA_WORKER_SHA256` for the new build. Verify `HIRAM_ORCA_PACK_SHA256` and `HIRAM_ORCA_PROFILES_SHA256` against the original installation. |
| `ORCA_MODE`, `ORCA_SOCKET`, `ORCA_PEER_UID`, `ORCA_AUTHORITY`, `ORCA_API_TOKEN` | Use the `HIRAM_ORCA_` prefix. Update the socket path and retain the original journal authority. |
| `orca-worker serve` | `$HIRAM_HOME/bin/hiram-orca serve` for sockets. Add `--stdio` only for managed workers with a separate private home. |

## Roll back before reopening

Stop Hiram. With the same variables and build, run the following.

```sh
"$worker" migrate --from "$old" --rollback
```

The tool refuses a changed inventory, including new jobs and new ACKs.
Reconcile any such changes with the consuming application. Rollback restores
the original path and keeps the inactive migrated tree under the migration
directory. Restore the original service configuration and binary pins before
restarting the old service. A rolled-back Hiram home remains blocked.
