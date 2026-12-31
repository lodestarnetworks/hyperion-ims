# Recovering N5 reservations after a restart

Use this option on a single P-CSCF whose policy server gives each grant a
stable, unique resource URI. It protects known N5 releases if the process
stops unexpectedly. Existing installations keep their in-memory retry
behaviour unless you enable recovery.

## Before enabling

Drain calls and registrations, reconcile outstanding reservations with the
PCF and take a protected backup. Use an edge-local, private, persistent
`data.dir` on a filesystem supporting atomic rename and file and directory
sync. Give this edge exclusive access. Never run two processes or an active
and standby edge against the same store. Keep the notification listener
behind a trusted network boundary that admits only the configured PCF.

Add the following settings to the existing policy configuration. Keep the
deployment's notification settings and any mixed access pools.

```yaml
pcscf:
  rx:
    enabled: true
    interface: n5
    pcf: https://pcf.example.net
    n5_recovery: true
    n5_recovery_limit: 4096
```

Both `n5` and `mixed` are supported. Use a direct HTTPS origin. Plain HTTP
is restricted to literal loopback addresses in isolated trials. Discovery,
redirects, credentials, URL prefixes and query strings are unsupported.
The PCF must return a resource immediately under its application session
collection and keep resource identifiers unique across restarts. A PCF
that recycles identifiers could release a newer grant on a delayed retry.

Enabling, disabling, moving the store or changing the peer or limit requires
a drained restart. The limit counts active resources, pending releases and
in-flight creates together. Zero or omission selects 4,096, the maximum.
When full, new policy creates are refused. Existing releases retain priority.

## What happens during recovery

1. Hyperion writes a private record before accepting a grant. Each record
   under `data.dir/n5-reservations` contains a session ID, PCF resource,
   signalling recovery flag, format version and checksum. The directory is
   mode 0700 and records are mode 0600, each limited to 2 KiB. Allow space
   for one temporary replacement per record. Protect the whole directory
   like the UE checkpoint. A checksum detects corruption, it cannot
   authenticate edits by someone with write access.
2. The edge records release intent before sending the delete request.
   Success, an already absent resource (404), or a PCF termination retires
   the record. Other responses retain it for retry. For a known reservation,
   the edge acknowledges a termination callback only after durable cleanup.
   If storage fails or creation is still pending, it returns HTTP 503.
   Configure the PCF to retry failed callbacks. A restart before a failed
   callback is retried may still find the previous reservation on disk.
3. At startup, a matching unexpired registration checkpoint may reclaim
   its signalling reservation if the stored peer, session and resource
   match and release has not begun. The edge rechecks the recovered policy
   owners before opening the callback listener. Media and unmatched grants enter the
   release queue. A missing or unreadable UE checkpoint leaves every
   recovered grant unclaimed. This mode assumes calls on this edge do
   not survive process loss. Do not enable it where another edge takes
   over the same grants.
4. Housekeeping visits up to eight due releases every five seconds with
   a shared one-second HTTP budget. Failed attempts back off. Disk sync
   latency is additional. Measure storage latency before rollout.

## Offline standby inventory

On Linux, give the probe an absolute, canonical path to a quiescent local
copy of `data.dir`. Use a copy that preserves ownership and modes.

```sh
./bin/hyperion-ims-probe n5-inventory -data /srv/offline/ims-data
```

The probe checks only directory and entry metadata under `n5-reservations`.
It leaves pending files in place, opens no grants and contacts no PCF.
Only a stable empty private directory returns exit zero and verdict `empty`.
JSON counts for `nonempty` and `unsafe` describe apparent records, temporary
files and invalid entries. They cannot establish grant validity. Missing,
unreadable, changed or over-limit stores (more than 4,096 entries) block
the check. Treat failed or incomplete scans as unknown even with zero counts.

An empty store cannot rule out in-memory work or resources held at the PCF.
Reconcile independently with the PCF. This check never authorizes cutover
or changes the single-owner restriction.

## Operational checks

Compare `ims_n5_recovery_loaded` with `ims_n5_recovery_claimed` after
restart. Check `ims_n5_pending_deletes` drains and `ims_n5_recovery_tracked`
agrees with remaining resources. Monitor `ims_n5_pending_creates`,
`ims_n5_recovery_full` and `ims_n5_recovery_errors`. The last two count
capacity refusals and storage or unsafe resource errors since startup.

A corrupt, over-limit or foreign store blocks startup. Isolate the edge,
preserve the files, verify directory permissions and compare records against
the original PCF before restoring service. Avoid deleting records to clear
a backlog. Before rollback, drain every grant and verify the PCF inventory.
Older binaries do not process the store. Never replay a stale backup
against a running policy server.

If a creation reply is lost, has no usable resource URI, or the process
stops before durable publication, the peer may hold a grant the edge cannot
identify. A storage failure can also leave outstanding work only in memory.
Use the PCF's own expiry and reconciliation facilities for these cases.
The tests exercise synthetic HTTP/2 policy and local process restarts.
They establish neither live PCF interoperability nor radio bearer delivery.
