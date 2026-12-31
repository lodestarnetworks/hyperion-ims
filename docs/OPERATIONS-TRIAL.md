# Isolated trials of the new operating controls

Every option below is disabled by default. Save the original configuration and state first. Run trials on disposable systems with synthetic identities and no external routes. Drain the node and remove new keys before loading an older release. A downgrade with incomplete financial work requires reconciliation first.

## Mixed policy on one edge

Use this mode only where the access gateways guarantee one source address per device and disjoint subscriber pools by access. Addresses are an operator-controlled classification of authenticated registrations. They cannot distinguish radio types when the same pool, shared NAT, or a retained address covers both. Keep fixed Rx or N5 for those deployments. The new mode requires a direct PCF and an existing Rx Diameter peer.

```yaml
pcscf:
  own_addresses: true
  nat: false
  rx:
    enabled: true
    signalling_aar: true
    interface: mixed
    lte_pools: ["192.0.2.0/24"]
    nr_pools: ["2001:db8:5::/48"]
    pcrf_host: pcrf.example.invalid
    pcrf_realm: example.invalid
    pcf: https://pcf.example.invalid
    notify_listen: "127.0.0.1:7778"
    notify_uri: "http://127.0.0.1:7778"
```

These example names and local callback listener are placeholders. Arrange a protected, reachable callback path in the lab. Authentication of the subscriber and enforcement of the assigned address are prerequisites. A handset access header or SDP address cannot select a policy server. An unknown address gets no dedicated policy request and calls may proceed on the default bearer. A peer refusal or timeout does not trigger an attempt on the other interface.

The edge records the backend per reservation. Re-INVITEs refer back to that leg's registration. Mixed policy topology changes need a drain and restart. The private registration checkpoint retains the PCF resource for a direct peer and validates the collection and peer before reuse. A mismatched binding is discarded. The checkpoint does not restore an active call or guarantee cleanup when a peer commits a create without returning its resource location. Reconcile those outcomes with the peer before declaring a clean run.

Inspect `ims_policy_operations_total` by backend, operation and outcome. These are local request outcomes. A positive answer alone cannot prove radio resource allocation. Review both peer counters and actual bearer and media observations.

Watch `ims_n5_pending_creates` and `ims_n5_pending_deletes`. New allocations are held back at 4,096 in-flight creates or pending deletes. Deletion retries transient failures up to three attempts in the caller's budget. The edge revisits up to eight due deletes per five-second housekeeping pass with a shared one-second deadline and per-resource backoff. A confirmed termination or HTTP 404 clears the handle. The retry list defaults to memory only. A single edge with a persistent private directory can enable [N5 restart recovery](N5-RECOVERY.md). Drain reservations and reconcile both peers before planned restart or rollback.

## Reserved work during overload

Enable `admission.protect_edge_sessions` to give a bound mobile refresh and a verified BYE separate small reserves when ordinary incoming slots run out. A busy registration table, missing association, unauthenticated first registration or unsupported request cannot obtain priority by presenting headers. The ordinary authentication checks and per-source limits still apply. Allow for the extra concurrency when sizing handlers and retained transactions. Disable the option to stop new use of these reserves. Measure under non-exempt load, with already established audio, and review refusals and retry timing alongside worker and downstream saturation.

## Registration placement trial

Set `cluster.shadow_replicas` to 1, 2 or 3 at startup to evaluate a primary with that many backups across sites. Read `status.shadow_placement` from `GET /api/v1/cluster`. It compares remote recipients for published registration changes, projected ownership changes and missing copies across 256 partitions from this member's perspective. Repair traffic is separate. Every existing replica still receives the normal updates. These estimates convey no exclusive write authority during a partition. Set zero or remove the option and restart to stop collecting them.

## Credit grant journal

For an idempotent external rating provider, enable both `tas.rating.durable_completion` and `tas.rating.track_grants`. Keep the helper command and state directory stable. Use one writer, persistent local storage, private directory permissions and a filesystem supporting durable directory sync and atomic rename. Include the extra synchronous write in capacity testing. Restart when changing these settings.

1. Before calling the provider, Hyperion persists a random grant identifier in a private `.open` marker under `tas/rating-completions`. A definite refusal removes it. A storage fault blocks new rated work.
2. A known final duration atomically replaces the open marker with a completion marker. The helper must deduplicate the UUID and exact duration and acknowledge only committed receipts. Retries keep both values. An unanswered attempt with a known end can settle at zero.
3. An ambiguous authorisation or an interruption with no final duration leaves the intent outstanding. On restart, `ims_tas_rating_unresolved` and the rating status count these intents. Each consumes a slot in `max_outstanding`. The server never retries authorisation or sends a guessed duration. Other known completions can proceed while capacity remains.
4. Stop and preserve the node's state before reconciling. For each outstanding UUID compare the external grant, independent answer and release evidence, call records, and provider receipts. Document any cancellation or settlement and obtain a definitive receipt. Move only reconciled intents to a retained private archive outside the spool while stopped. Keep uncertain ones in place. Do not edit checksummed files. Conflicts, unsafe files and changed providers stop recovery. Restart with the same settings and confirm no duplicate effect or unresolved balance before upgrading or rolling back.

## Evidence

`TestMixedPolicyVoNR`, `TestMixedPolicyRegistrationCheckpoint`, `TestTrackedGrantProcessLoss`, `TestTrackedGrantLostReceipts` and `TestTrackedGrantStorageAndConflicts` are synthetic checks. See [the probe](../cmd/hyperion-ims-probe/README.md) for reconnect measurements, [routing](ROUTING.md) for offline route comparison and [the equipment register](ORDINARY-LAB.md) for independent tests.
