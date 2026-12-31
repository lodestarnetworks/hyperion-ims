# The Call Continuity Release

31 December 2026 | Compared with Hyperion IMS [`f52d8c4`](https://github.com/lodestarnetworks/hyperion-ims/tree/f52d8c46e74fa9f8204fc1b6b2f1ecb096daa323)

**Enter one phone number. See which servers handled the call, which relays saw a gap and what happened to the credit request.**

A caller reports three seconds of silence. The call record says “answered”. Both phones are still registered. Where do you look next?

Open [Number lookup](docs/OPERATIONS.md). Follow the call from the caller’s edge through the serving core to the destination. Compare the packets each relay saw from each phone. If one relay saw the caller’s audio and the next counted none, you have a specific stretch of the route to investigate. The console flags any server that could not answer the lookup.

The [26 December Resilience Release](https://github.com/lodestarnetworks/hyperion-ims/tree/f52d8c46e74fa9f8204fc1b6b2f1ecb096daa323) already brought call control, a media relay, subscriber services and a web console into one Linux service. This upgrade brings the records from those systems together and gives a standby more of what it needs to carry an answered call.

## Try the console

Open [the downloadable demo](https://github.com/lodestarnetworks/hyperion-ims/raw/refs/heads/main/docs/number-lookup.html) in a browser. All 15 cases use synthetic data. Start with **Earlier usage unconfirmed**. A successful final report can coexist with an outstanding earlier report. Change the example to **Policy refused at setup** to see how the next investigation changes.

[![Example number lookup including the latest call, registration and missing server evidence](docs/number-lookup.png)](docs/OPERATIONS.md)

## What changes for the engineer on duty?

| Question | Resilience Release | Upgraded Hyperion IMS |
| --- | --- | --- |
| Why did the last attempt fail? | Search registrations, live calls, call records and activity separately. | [Compare the last failure with the latest call](docs/OPERATIONS.md#read-the-evidence), even after a successful redial. See the response, a suggested next check, nearby server losses and which steps another server took over. |
| Did both sides send audio? | See packet counts, loss, jitter and a one-way audio warning on individual records. | [Compare both directions across relays](docs/OPERATIONS.md#trace-a-break-in-audio), including the longest measured gap and estimated missing packets. A measured zero and an unavailable reading look different. |
| Did the network approve voice service? | Inspect policy and charging indicators on individual calls. | [Follow decisions on each leg](docs/OPERATIONS.md#check-policy-and-charging-by-leg). See the initial policy answer, later changes, a credit grant or cutoff, the final usage reply and any earlier report still unconfirmed. |
| Can one edge serve both 4G and 5G policy? | Configure the edge for either 4G Rx or 5G N5. | [Mixed policy](docs/OPERATIONS-TRIAL.md#mixed-policy-on-one-edge) selects the interface per authenticated registration when the network assigns separate address pools. Optional [N5 recovery](docs/N5-RECOVERY.md) tracks known reservations across a restart on the same edge. |
| Did a change coincide with the fault? | Open saved versions and compare one with the running settings. | Administrators can [see which sections changed near the failure](docs/OPERATIONS.md#check-a-configuration-change), spot a save made during the attempt and simulate the current route before deciding whether to restore. |
| Can this server come out of service? | Inspect calls and service health, then coordinate the change manually. | [Drain a member](docs/MAINTENANCE.md) and watch the remaining calls, media, records and policy work. Review the [impact of a restore](docs/OPERATIONS.md#review-a-configuration-restore) before confirming it. |

Check the access network to confirm it actually reserved the bandwidth. A final usage acknowledgement covers that report only. The provider’s records show the actual debit. A nearby configuration save is a lead to investigate.

## What happens when the serving process disappears?

The earlier cluster could share registrations and steer requests to another server. Its [call continuity test](https://github.com/lodestarnetworks/hyperion-ims/blob/f52d8c46e74fa9f8204fc1b6b2f1ecb096daa323/internal/app/site_loss_test.go) kept the phone-facing edge and its audio relay running while the serving core failed.

With [mobile recovery enabled](docs/CLUSTER.md#phones-on-a-floating-address), a compatible standby can prepare protected phone connections and answered call state before it takes the shared address. That gives either party a way to put an eligible call on hold, resume it or hang up through the new owner. Calls still ringing can be lost.

[Charging recovery](docs/CLUSTER.md#6-calls-that-lose-their-core) can continue the original credit and accounting sessions. An unanswered usage update keeps its original request number on retry. In a two-member cluster, the replacement closes the sessions on hang-up. Autonomous charging after takeover requires a majority in a cluster of at least three.

**A broken link alone cannot establish that the old server has stopped.** The experimental [two-member address permit](docs/FLOATING-PERMIT.md) requires an independent controller to exclude the previous owner before granting permission. These recovery options are off by default. The separate [desk phone](docs/ACCOUNT-RELEASE.md) and [carrier hang-up](docs/CARRIER-HANGUP.md) trials retain their majority requirements.

## When two calls share an identifier

A carrier can reuse a call identifier while the previous call is still closing. A delayed hang-up must end only the call that generated it. Hyperion now checks the original call, the times it was created and answered, the parties and the tags before accepting a shared ending. The same protection extends to [the relay](internal/scscf/takeover_media_test.go) and [the recording request](internal/media/record_generation_test.go). Repeatedly taking the same call back counts one busy carrier line.

The charging server can also reply after another core has taken responsibility. A late refusal from the previous credit state must leave the new grant alone. [Regression tests](internal/scscf/shared_end_identity_test.go) exercise both a late refusal and a late renewal, including a usage report that is still awaiting confirmation. [Offline accounting](internal/rf/ownership_test.go) keeps separate records when one call starts before its predecessor finishes.

## Put the upgrade to the test

The earlier [audio check](https://github.com/lodestarnetworks/hyperion-ims/blob/f52d8c46e74fa9f8204fc1b6b2f1ecb096daa323/cmd/hyperion-ims-probe/rtp.go) verified ten packets each way. The new [paced audio test](cmd/hyperion-ims-probe/README.md#paced-numbered-two-way-media) schedules **6,000 packets in each direction over two minutes**. The multi-call probe can follow the same pair of packets through send, Linux arrival and application read to [explain the longest gap](docs/THREE-SITES.md#find-where-the-longest-read-interval-occurred).

Try a [lost route confirmation](docs/ORDINARY-LAB.md#check-a-lost-reply-after-a-real-route-change) in the isolated Linux lab. The sender asks for status, verifies the lock and checks the route. The test checks that the writer changed it only once. Or [rehearse an upgrade](deploy/lab/STAGED_UPGRADE.md) on three disposable processes, reject a build and watch the runner restore each attempted member in reverse order.

The test suite grew from **1,098 to 1,837 top-level Go test functions** and from **10 to 19 fuzz targets**. The single-host drills cannot establish speech quality on a handset, production capacity or recovery after losing a physical site. The [equipment checklist](docs/ORDINARY-LAB.md) and [multi-site exercise](docs/THREE-SITES.md) lay out those next checks.


## What we verified in this release

In isolated Linux tests, a second core took responsibility for a call after its charging core stopped. We checked the credit session during takeover, a hang-up at the point of takeover, the end of a credit grant and the loss of a carrier-facing process. In a separate test, 64 calls ended immediately after answer. The accounting server received exactly 64 starts and 64 stops, with no writer left open.

We exercised eight route confirmation cases three times each. In the lost-reply case the writer had already changed the route. The sender asked for the current status and checked the actual route and exclusive lock. It never issued a second change. The test also refused to release traffic when the writer claimed success with the old route, lost its lock or stopped answering.

The [ordinary voice test plan](docs/ORDINARY-LAB.md) describes how to repeat the exercise. Trials used synthetic calls and isolated processes on one physical machine. They do not establish an interruption time across a live network. For upgrades, preserve your current configuration and persistent state, review [maintenance](docs/MAINTENANCE.md) and rehearse the change and rollback before enabling new recovery features.
