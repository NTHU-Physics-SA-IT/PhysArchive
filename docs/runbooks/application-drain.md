# Application activity during maintenance

Status: Active

The standard [backend build](../../backend/Dockerfile) packages the observer
and reader together. Verify the exact main release digest and the files in
the image before relying on its logs. Issuing a new image does not update a
running worker. See [production deployment](../production-deployment.md).

The [worker observer](../../backend/app/core/drain.py) and
[window reader](../../backend/app/maintenance/read_drain.py) supplement
independent host observations. An older running release cannot acquire them through a
configuration change. They are off by default. To enable them, obtain separate approval
and set `DRAIN_TELEMETRY_ENABLED=true` for an instrumented process at startup. No public endpoint, database migration,
Docker access, readiness override or admission control is added. The host
monitor stays independent. Never enable a deletion worker just to collect
telemetry.

The application emits one `PHYSARCHIVE_DRAIN ` line per process about every
two seconds to stdout. Each record includes role, PID inside the process
namespace, random generation, sequence number, wall and monotonic timestamps,
state, and two fixed maps. `active` counts current work and `started` counts
starts since this worker generation began. The maps overlap. Do not add them
to estimate a number of user writes.

| Counter | Observed scope |
| --- | --- |
| `http` | Entire HTTP ASGI call, including streams, health probes, reads with side effects and awaited response callbacks |
| `websocket` | Full WebSocket invocation from entry through unwinding |
| `transaction` | Outermost SQLAlchemy transaction on the application's session factory, including read-only work. Nested savepoints do not add another count. |
| `staging` | PDF validation, staging lifetime, cleanup and the actual copy thread |
| `storage` | Queued and executing upload, version-capture and compensation calls, including time spent in SDK multipart transfer |
| `compensation` | Failed-upload reference check and compensation |
| `cleanup` | One permanent-deletion operation, including superseded-file processing, and direct legacy cleanup calls |
| `reconcile` | One pass of the dedicated reconciliation runner, if separately active |

SQLAlchemy emits paired outer transaction events on the synchronous session
underlying AsyncSession. [Event reference](https://docs.sqlalchemy.org/en/20/orm/events.html#sqlalchemy.orm.SessionEvents.after_transaction_create)
and [async event integration](https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html#using-events-with-the-asyncio-extension).
Only the thread that executes a queued storage or staging function can release
its counter. Cancelling its awaiter does not prove the thread has stopped.
Cancellation before dispatch can be confirmed invalidates that generation.
Any accounting underflow, failed or short telemetry write, stalled event loop,
or missing heartbeat makes the data unusable. Keep the stdout sink draining,
bound its retention and test backpressure before production adoption. A blocked
log writer can delay process shutdown.

### Observation procedure

1. Independently pin the release, host boot, container IDs and process
   generations from trusted runtime supervision and a separate enrollment
   capture. Match the four web workers to container PIDs, excluding the
   multiprocessing helper. Host PIDs alone need not equal container PIDs.
   If a reconciler is active, also require its separate enrollment and records.
   Use one host clock domain and distinct PIDs. Stop on ambiguous mappings,
   additional writers or conflicting namespaces. Never derive the allowlist
   from the observation window itself.
2. Use a trusted source restricted to the enrolled containers. Preserve every
   complete tagged record, including malformed, extra and terminal records.
   Do not expose mixed application logs or use untrusted request text to
   establish identity. There is no signature on a log line. Require bounded
   log retention, no truncation and continuous capture. The reader consumes
   only tagged lines in `--prefixed` mode, or strictly unprefixed JSONL
   without that option. It rejects unrelated lines and mixed framing.
3. Capture a fresh finite window of about 40 seconds, with no more than 4096
   lines of 4096 bytes each. Immediately supply it to the reader on the same
   clock domain. It requires EOF within ten seconds. Run from `backend/` using
   independently verified `PID:32-lowercase-hex-generation` pairs.

```sh
python -B -m app.maintenance.read_drain --prefixed \
  --worker "$WEB1" --worker "$WEB2" --worker "$WEB3" --worker "$WEB4" \
  < "$TRUSTED_WINDOW"
```

Add `--reconciler "$RECONCILER"` when that worker exists. A result with
`reconciler_observed=false` cannot establish that the runner is disabled.
Verify external schedulers separately. Require all workers to overlap for
at least 30 seconds, with contiguous sequences, monotonic counters, no
clock jump over 250 ms in the wall-to-monotonic offset through the time of
reading, and each interval and final sample age at most five seconds on
both clocks. Recheck the enrolled generations
and host evidence after capture.

- Exit 2, `unavailable`, any process error or missing output invalidates
  the entire window. Never splice two generations or remove a bad sample.
- Exit 1, `activity`, means work was active initially or began during the
  observation, even if it finished between samples. This includes health
  checks. Keep required probes running. Do not filter their records away.
- Exit 0, `no_change_observed`, means only that the monitored counters were
  quiet. **Every result carries `drain_verified=false`.** Never connect
  the exit code to deployment, rollback, service control or write admission.

The observer cannot enumerate external database sessions, uncompleted
server-side multipart transfers, durable work awaiting a retry, detached
external processing or independent manual jobs. Verify those using separately
approved read-only checks. Correlate with the host samples and identity of
every writer. Missing data or evidence for a different generation blocks
further operations.
