# Hyperion IMS resilience release

26 December 2026

**Keep the answered call connected. Keep unrelated calls running. Give the operator a way to see when something goes wrong.**

This release changes how Hyperion follows a call from the first registration to the final hang-up. Registration, routing, subscriber services and media now share more of the checks needed to decide who can act on that call. The release also separates time-sensitive work from background tasks that can take longer.

[Compare the three IMS architectures](../COMPARISON.md) | [Installation](INSTALL.md) | [Two-node setup](CLUSTER.md)

## What operators gain

| Situation | Earlier public build | This release |
| --- | --- | --- |
| Several phones ring for one call | A losing branch could release audio that the answering phone still needed. | Hyperion keeps the shared call record and media while the winning branch is active. [Ring-group tests](../internal/app/accounts_forks_test.go) |
| A subscriber forwards a call | Diversion could follow different rules from a directly dialled call. | Hyperion checks the subscriber’s outgoing restrictions and applies credit authorisation when the onward call is chargeable. [Forwarding tests](../internal/app/tas_trust_forwarding_test.go) |
| A phone requests a transfer | Shared call details could carry too much weight when identifying the requester. | The serving edge can confirm which subscriber’s device requested the transfer. [Transfer tests](../internal/app/transfer_sides_test.go) |
| A device starts sending audio | The relay could learn a destination from the first arriving packet. | The default policy checks the source against the expected party, with support for phones behind a router. [Media tests](../internal/media/policy_test.go) |
| A background task fails | A fault in one task could stop the shared process. | Guarded tasks can release their resources, record the failure and let other work continue. This cannot contain every native library or system failure. [Recovery tests](../internal/tas/goroutine_panic_test.go) |
| A subscriber sends a burst of texts | One sender could tie up the built-in delivery queue. | Per-sender limits and queue budgets protect capacity for other subscribers and voicemail notices. [Queue tests](../internal/smsc/limits_test.go) |
| A node is copying data slowly | Delayed heartbeats could make a healthy peer look offline. | Hyperion handles heartbeats separately from applying replicated data. [Cluster tests](../internal/cluster/liveness_test.go) |
| A monitor asks whether the server works | A running process could appear healthy when work had stalled. | Health probes exercise timers, worker tasks and responsive SIP listeners. Persistent failures become visible after a 15-second grace period. [Health tests](../internal/api/health_test.go) |

The release also separates access to recordings and traces from routine monitoring, masks sensitive sign-in material and stores large replicated items such as voicemail recordings separately during normal operation. See the [access tests](../internal/api/scopes_test.go) and [checkpoint tests](../internal/cluster/checkpoint_test.go).

## Before upgrading

1. **Plan a quiet window.** Keep a restorable copy of the previous executable, settings and data. Validate the new executable with your configuration using `-check`. A restart can interrupt calls. Verify the upgrade and rollback on a separate test node first.
2. **Check registration and routing.** Verify the public identities in subscriber profiles, trusted core addresses and carrier routes. Keep customer equipment and carrier gateways separate from trusted core nodes. Test each phone model as the called party and confirm sound in both directions.
3. **Check service features.** Exercise forwarding to permitted and barred numbers, a transfer, a ring group, voicemail and SMS. Verify charging on the onward leg. Older cluster peers can require compatibility handling for transfers, so repeat the tests after upgrading every peer.
4. **Check monitoring permissions.** Read-only keys no longer grant access to recordings, traces or the full configuration. Use `/readyz?diameter=1` when the subscriber database link is a requirement. The default `/readyz` can still return ready during an HSS outage.
5. **Protect recordings during rollback.** A clean stop writes the full replicated state for older versions. After an unclean stop, preserve the complete data directory and use the new binary’s [offline checkpoint command](../cmd/hyperion-ims/cluster_cmd.go) with the service stopped before returning to the older format. Verify the checkpoint and file ownership before starting the previous version.

## What the test counts mean

Compared with [the previous public revision](https://github.com/lodestarnetworks/hyperion-ims/commit/6789befe556ff779c91a39eb0b03f1bded67ae9f), the number of top-level Go test functions rose from **491 to 1,098**. That adds **607 tests**, plus **10 new fuzz targets** that exercise parsers and message handling with unusual inputs. The counts exclude the shared test launcher, benchmarks and individual subtests.

Run the [Linux checks](../.github/workflows/test.yml) from the repository root on an idle test machine with the [build dependencies](INSTALL.md) and Node.js installed.

```bash
go mod verify
make check
make race
```

The [encrypted ring-group test](../internal/app/accounts_forks_srtp_test.go) recorded one unexpected acknowledgement refusal in a pre-release suite run. It passed three immediate reruns and a separate race-detector run. The cause of that intermittent result remains unconfirmed.

The [earlier LTE lab results](TESTS.md) are dated separately. The source counts and software checks do not establish a subscriber capacity, a failover guarantee for active calls or emergency-service acceptance.
