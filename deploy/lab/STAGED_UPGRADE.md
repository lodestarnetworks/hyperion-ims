# Rehearse a staged upgrade

Run [staged_upgrade.py](staged_upgrade.py) on two **trusted local Linux builds**. The lab starts three IMS processes, upgrades one canary, then upgrades the other two in order. It checks all three after each change. A rejection stops promotion and restores every attempted node in reverse order, including the node that failed. The report records the actual mix of running releases at each gate.

## Isolation

Use an unprivileged account, Python 3.11 or newer, an executable temporary directory and a disposable Linux network namespace with only loopback. The lab refuses root and other interfaces. The executables run with your account's filesystem access. Use a disposable VM if the machine contains sensitive files. Never connect a web upload or user-supplied command to this runner.

From the repository root on a test machine that permits nested user namespaces, open an isolated shell.

```bash
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  exec unshare --user --map-user=1001 --map-group=1001 -- bash --noprofile --norc
'
```

All remaining commands run inside that shell. Set these variables to your two different builds. The runner copies both into its private directory and verifies each copy's SHA-256 before every start. It creates synthetic settings and local state for each node on 127.0.0.2 through 127.0.0.4. It never reads an installed configuration, controls a system service or signals a process supplied by the operator. Each trial stops its own processes and removes its temporary files on completion.

```bash
export HIMS_LAB_PREVIOUS=/path/to/previous/hyperion-ims
export HIMS_LAB_CANDIDATE=/path/to/candidate/hyperion-ims
trial=(python3 -B deploy/lab/staged_upgrade.py "$HIMS_LAB_PREVIOUS" "$HIMS_LAB_CANDIDATE")

"${trial[@]}" > promoted.json
"${trial[@]}" --rollback > restored.json
"${trial[@]}" --reject-at 2 > rejected.json  # Expected exit 1
```

## One-command rollback

`--rollback` exercises a full rollback immediately after promotion. To initiate it yourself while all three candidates are still running, start a bounded trial in the background.

```bash
"${trial[@]}" --hold 120 > operator.json &
controller=$!
```

After promotion the controller prints a command to standard error. Run that command in the same shell. Replace the placeholder below with the displayed handle.

```bash
python3 -B deploy/lab/staged_upgrade.py rollback HANDLE
wait "$controller"
```

The private controller accepts one rollback request from the same user in the same network namespace. The random handle expires after use. It cannot select a filesystem path, binary, PID or network destination. The controller allows 1 to 600 seconds for a request. If the window closes, it rolls back automatically and reports a rejection. Keep the handle out of published logs.

## Checks and scope

- Both builds must accept the lab settings and reject a configuration with SMS body tracing enabled under the privacy requirement.
- Each change starts with a clean stop. The runner backs up the complete synthetic working directory, including settings and state. It compares a digest of relative names, modes and per-file hashes before and after copying, then again before and after restoring. It refuses a changed backup and still attempts the remaining restores.
- Each running process must return HTTP 200 on `/healthz` and `/readyz`, plus SIP 200 to a fresh UDP OPTIONS request matched by source and Call-ID. A disconnected subscriber database is intentional. Strict readiness at `/readyz?diameter=1` must return 503 in this fixture.
- `--reject-at 1`, `2` or `3` adds an online Diameter requirement at that exact step. The real 503 response blocks further promotion. A successful recovery still returns a nonzero exit so automation cannot mistake a rejected candidate for a pass.

This measures binary restarts and offline state recovery on three independent instances. Cluster replication, traffic draining, ongoing calls, production data migrations, connected subscriber databases and service-manager boot need separate trials. For production rollback after an unclean stop, follow the [offline checkpoint guidance](../../docs/RESILIENCE.md#before-upgrading).

## Reading the evidence

Standard output contains one JSON report. Exit 0 means `promoted` or an explicitly requested `rolled_back`. Exit 1 means `rejected` with successful recovery. Exit 2 means `failed`, including incomplete restoration or cleanup. Check `preflight`, `cleanup`, stage order, probe values and hashes before accepting evidence. The separate rollback client prints a short acknowledgement. Keep the controller's full report for review.

The following excerpt illustrates a rejection on the second node. Hash values and the stage list are abbreviated. A full report includes the SHA-256 hashes for both releases, all nodes checked at each gate, and a final `restored` check of the complete fleet after rollback.

```json
{
  "schema": "hyperion.staged-upgrade.v1",
  "scope": "disposable-loopback-only",
  "previous_sha256": "...",
  "candidate_sha256": "...",
  "preflight": true,
  "outcome": "rejected",
  "attempted": [1, 2],
  "promoted": [1],
  "rolled_back": [2, 1],
  "reject_at": 2,
  "reason": "Node 2 required an online Diameter peer",
  "stages": [
    {
      "stage": "promote",
      "node": 2,
      "passed": false,
      "backup_sha256": "...",
      "checks": [
        {"node": 2, "release": "candidate", "generation": 2, "health": 200,
         "ready": 200, "diameter_ready": 503, "sip_options": 200}
      ]
    }
  ],
  "cleanup": true
}
```

`node: 0` denotes a whole-fleet stage. An unchanged node remains at generation 1. A candidate normally runs at generation 2 and a restored previous binary at generation 3. Each successful `rollback` records matching `backup_sha256` and `restored_sha256` before starting the previous binary. A failed stage can contain only partial checks. The report describes this local run and carries no signature.

Run all tests with the two variables set as above. Without the executable variables the integration cases are skipped.

```bash
python3 -B deploy/lab/test_staged_upgrade.py -v
```
