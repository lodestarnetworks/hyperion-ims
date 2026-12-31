# Ordinary voice and messaging evidence

The register is an offline checklist. Creating, checking and scoring it sends no traffic. Only use provisioned test identities, consenting endpoints and an authorised, isolated lab for subsequent equipment work. Keep all real endpoint, profile, device and trace details in the operator's protected evidence store.

## Start a run

Use a new file for each device set, build, topology or configuration. Each device set has one iPhone, one Samsung Galaxy and one Pixel. Add runs for further models. A family or combination that cannot be exercised stays visible.

```sh
python3 -B deploy/lab/acceptance.py create ordinary-services.csv
python3 -B deploy/lab/acceptance.py check ordinary-services.csv
python3 -B deploy/lab/acceptance.py gate ordinary-services.csv
python3 -B deploy/lab/test_acceptance.py
```

The file starts with 580 pending rows. The first six columns are the case definition. The checker rejects changed definitions, duplicate or missing cases and incomplete evidence. The gate returns 0 only when every row is marked pass, 1 for any remaining exception, and 2 for an invalid file. A successful check only establishes register consistency. A reviewer must still inspect the underlying records.

## Keep the register shareable

Use short opaque aliases starting with a letter, with letters, digits, dot, underscore or hyphen. Use at most 64 characters and fewer than seven consecutive digits. Never put telephone numbers, subscriber identifiers, addresses, keys, recordings, packet contents or file paths here. Example references include `trace-blue`, `device-C` and `review-delta`. Keep the mapping separate. Inspect before exporting. The format checks cannot guarantee anonymity.

- The result is one of `pending`, `pass`, `fail`, `blocked` and `unsupported`. The last three require a reason reference with an owner, impact, corrective action and proposed retest. Keep a missing device blocked.
- Every non-pending row needs a UTC timestamp such as `2026-01-01T10:00:00Z`, a profile reference and a review reference. The profile identifies the build hash, settings, topology, test contract, applicable profile version and acceptance thresholds fixed before the run.
- For executed cases, equipment and trace references identify exact model, OS, carrier bundle, modem firmware, test SIM profile, access network, peer and time-synchronised endpoint and network observations. Record the direction from the device's perspective.
- For media passes, record both endpoints, negotiated codec, stream continuity, measured delay and loss, and the allocation and release on the relevant network element. Record separate assessed speech quality where applicable. A packet count cannot establish intelligibility.
- Messaging and interconnect passes also need a partner reference for the independent SMS centre or peer record. A simulator run belongs in the software evidence set. Do not transfer those outcomes into equipment acceptance.

## Test fixtures and decisions

Use two ordinary subscriber aliases, a third transfer destination, a withheld identity, a voicemail mailbox, a test SMS centre and two independently controlled simulated carrier peers. Configure all destinations in the lab. Disable public routes and external notification delivery. Verify isolation and capture baseline counts for active calls, grants, registrations, messages and media ports before starting.

| Case group | Exercise and evidence needed |
|---|---|
| Registration and idle | Correlate the protected response, granted lifetime, renewal at the agreed point, idle interval and one correctly delivered incoming call. Check protected UDP and TCP separately. |
| In-call services | Exercise hold and resume, digit delivery, attended and unattended transfer where supported, waiting, forwarding and voicemail. Verify the intended parties, privacy, control requests, final state and immediate redial. |
| Media and access | Use each access explicitly. Verify policy grant and removal on both endpoints and both media directions. Include IPv4, IPv6, NAT, secure media and transcoding. For each directed transition, record any lost speech, reconnection or redial and the pre-agreed continuity budget. |
| Messaging | Correlate submission and delivery IDs, the destination and delivery report. Repeat receipt loss and duplicate submission. Confirm exactly one intended delivery, expiry handling and no residual queued work. |
| Interconnect | Check the exact outbound dial string, number portability, calling identity, forwarding and withholding at each peer. Force the agreed refusal, early media, saturation, backup and recovery conditions. Compare established calls and new calls separately. |

After every case, reconcile call records, billing receipts, message delivery and media allocations against the independent endpoint. Retain the results of failed and superseded runs. A blocked or unsupported row needs a specific disposition in any operator review.

## Identifying receiver delay in a synthetic failure test

On a Linux test machine with isolated namespaces, `TestIndependentRelayPair/joint` accepts an optional `HYPERION_TRIAL_READER` setting. Leave it unset for ordinary tests. The opt-in comparison uses the existing `HYPERION_LOSS_NETNS=1`, `HYPERION_DRILL_INGRESS=1` and `HYPERION_INDEPENDENT_PAIR=small` or `full-rate` settings. Use the same load, CPU quota, frame period and five Go scheduler slots in both cases. The test launcher must start the process on logical CPUs 44 to 53 inside a sandbox that already permits 44 to 55. Keep the original network isolation and runtime limits.

* `stock` keeps one receiver goroutine per phone.
* `sharded` assigns sockets to two epoll loops on dedicated threads. The loops check their affinity to CPUs 54 and 55 on entry and exit. The simulator retains its own sockets and restores their timestamp mode. Setup errors, incomplete counts and cleanup errors invalidate the test.

Each result includes a `READER` line. For a successful sharded run there are two attached and closed inputs per call and the number of reads must equal the number heard. Compare the same failure side in both test orders. Check how many frames were due, missed by the sender, lost or late. Inspect kernel arrival times separately from the time the simulated phone read the packet. Include clock errors and missing observations. A change in receiver scheduling, CPU placement or socket polling can change the measured gap without changing the relay. These measurements alone cannot prove handset speech quality or physical site resilience.

## Check a lost reply after a real route change

This optional Linux test uses the disposable voice lab only. The test process requires a new network namespace with just loopback up. Never give it a service namespace. No part of the helper is built into the voice service.

Use the existing joint independent relay drill with `HYPERION_TRIAL_LEASE=ordinary` and `HYPERION_TRIAL_RECEIPT` set to `confirmed`, `missing`, `delayed`, `duplicate` or `stale`. Leave the latter unset for the original local writer. A separate process inherits the isolated phone network. It waits for exclusive ownership of the old worker's file lock. The sender asks it to replace the media host route once. The writer keeps the lock until shutdown.

The two processes use local UDP. If the first response is absent for 4 ms, only a fresh status read is allowed. The delayed case holds the original response until 20 ms after the status response. The sender checks the transaction, writer PID on the lock, exact main-table host route and selected next hop. Each run logs monotonic timestamps from the same machine. A second read after the transfer checks that there was only one write. A missing proof fails the trial. With the retained-frame test fixture, the same proof gates release of the originals and retries.

For the fault controls use `HYPERION_LOSS_NETNS=1 HYPERION_TEST_ROUTE_GUARDS=1` and run only `TestDrillRouteGuards` in an isolated namespace. It exercises false success with the old route, a missing lock and no usable reply. Neither local files nor local network inspection establish that a different physical server can safely take over. The simulated phones, the route writer and the relay processes still share one kernel.
