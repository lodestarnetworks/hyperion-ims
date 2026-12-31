# Lose a site without losing a call

A demonstration for a lab of your own: 100,000 registered phones and 1,000 calls with audio, spread over nothing that a single site could take with it. Each of three sites is removed in turn. It passes when nobody would have had to dial again.

Nothing in it is a promise about capacity. The figures it gives are yours, from your hosts and links.

## 1. What has to be there

| | |
|---|---|
| Three sites | One server each, with power and links of its own. Each site has a router, and the three reach each other over routes, not over one shared segment. |
| One address for the phones | It belongs to no site. The routes to it follow the server that has it: see [Sites joined by routers](CLUSTER.md#sites-joined-by-routers). |
| A subscriber database that outlives any one site | At least one HSS at a place that you do not remove, or one at each site with the same data. This guide does not test the HSS. |
| Hosts for the generators | At a fourth place, with nothing else on them. Two are a start. Add hosts until the generators miss nothing. |
| Synthetic identities | 102,000 from `999700000000001` on, as the [probe's guide](../cmd/hyperion-ims-probe/README.md) says, each with a number of its own. |

With one address, one site has all the phones and all the audio at a time. That is the hardest case for a takeover. To share the load between sites, give each an address of its own and run one P-CSCF for each address at every site.

## 2. Set up the servers

Join the three servers to [one cluster](CLUSTER.md). Then give each of them these settings. Only the name, the site, its own address (`192.0.2.1`) and the priority differ.

```yaml
node: {name: site-a, site: a}
cluster:
  enabled: true
  listen: "192.0.2.1:7946"
  heartbeat: 250ms
  dead_after: 2500ms
  recover_mobile_calls: true
  floating:
    - {address: 198.51.100.10/32, interface: site0, priority: 200}
  pools:
    icscf: icscf.ims.mnc070.mcc999.3gppnetwork.org
    scscf: scscf.ims.mnc070.mcc999.3gppnetwork.org
    tas: tas.ims.mnc070.mcc999.3gppnetwork.org
ims: {domain: ims.mnc070.mcc999.3gppnetwork.org, mcc: "999", mnc: "70"}
listeners:
  - {name: pcscf-udp, proto: udp, address: "198.51.100.10:5060"}
  - {name: pcscf-tcp, proto: tcp, address: "198.51.100.10:5060"}
  - {name: icscf, proto: udp, address: "192.0.2.1:4060"}
  - {name: scscf, proto: udp, address: "192.0.2.1:6060"}
  - {name: tas, proto: udp, address: "192.0.2.1:7060"}
pcscf:
  enabled: true
  listeners: [pcscf-udp, pcscf-tcp]
  icscf: "sip:icscf.ims.mnc070.mcc999.3gppnetwork.org"
  media: builtin
icscf: {enabled: true, listeners: [icscf]}
scscf:
  enabled: true
  listeners: [scscf]
  name: "sip:scscf.ims.mnc070.mcc999.3gppnetwork.org:6060"
tas:
  enabled: true
  listeners: [tas]
  name: "sip:tas.ims.mnc070.mcc999.3gppnetwork.org:7060"
media:
  builtin: {address: 198.51.100.10, port_min: 30000, port_max: 39999}
sip_guard: {trusted: ["203.0.113.0/24"]} # the generators
```

- **Keep `dead_after` at least two seconds above `heartbeat`.** A site that vanishes without a word is given up after `dead_after`. The silence in the calls is that long, or as long as your routers take to notice.
- **1,000 calls take 8,000 ports** at the relay: each phone's leg has two sides, with a port for the audio and one for its reports on each. The range above has room for 1,250 calls.
- **Name the generators' network under `sip_guard.trusted`.** Each of them sends for thousands of phones from one address, and the flood guard would shut it out.
- Set `quorum` nowhere: with three members, two have to agree that the third is gone, and that is the default.

Look at the console before you begin. Under **Cluster** every server hears the two others. The getting-started list says under *Another node for the phones* that both others can take the address over with its phones and their calls.

## 3. Start the load

Use the same start time for generators that run side by side. The first pair of commands makes the calls, 500 on each host.

```sh
./bin/hyperion-ims-probe lab-calls -pcscf 198.51.100.10:5060 -isolated-lab \
  -calls 500 -first 1 -rate 25 -hold 3h -refresh 30m -raw -start 2027-01-04T10:00:00Z > calls-1.json
```

```sh
./bin/hyperion-ims-probe lab-calls -pcscf 198.51.100.10:5060 -isolated-lab \
  -calls 500 -first 1001 -rate 25 -hold 3h -refresh 30m -raw -start 2027-01-04T10:00:00Z > calls-2.json
```

These register 100,000 further phones, 25,000 to a command, and then wait. Run it four times, with `-first` 2001, 27001, 52001 and 77001.

```sh
./bin/hyperion-ims-probe lab-reconnect -pcscf 198.51.100.10:5060 -isolated-lab -wait \
  -ues 25000 -first 2001 -percent 53 -per-socket 8 -concurrency 64 \
  -ramp 15m -window 5m -front-loaded -retries 2 > wave-1.json
```

## 4. Remove the site

1. Note which server has the address. Remove that site first.
2. **Take its links or its power away.** Stopping the service is not a failure: it hands the address over in good order.
3. Type a line in every generator at once, `site a removed` for example. The waves start with it: 53,000 phones register again, most of them in the first minute.
4. Wait for the waves to end. Leave the calls up.
5. Bring the site back. Go on when the console lists it as alive and its floating address as *standing by*, not *catching up*, and the check for the phones is green again.
6. Remove the site that has the address now, and then the third. Type a line in the call generators each time. For a wave at each of them, start the four `lab-reconnect` commands again as soon as they have ended. They withdraw their registrations at the end, which takes as long as the ramp.

## 5. Read the result

Join the reports of the calls:

```sh
./bin/hyperion-ims-probe lab-calls-join calls-1.json calls-2.json
```

| It passes when | Where |
|---|---|
| Every call lasted until its own phones hung up | `kept` equals `calls`, and `dropped` and `not_released` are 0 |
| Each phone of the waves is registered again within five minutes | `recovery.still_missing` is 0 in each of the four reports, `refresh.elapsed_seconds` is 300 or less, and there are no `retry_waves`, which come after the window |
| The generators were not the limit | `missed_by_generator` and `generator_misses` are 0, or close to it |

`longest_gap_ms` measures the interval between observations at a synthetic receiver. It includes normal packet spacing and scheduling delay. A handset may buffer audio, conceal missing frames or end a silent call.

Keep the reports, the settings, the versions and the log of each server together. Report a run that failed with those that passed.

## 6. What it does not show

- Real phones and radio. The generators register without IPsec, as a phone on the public Internet may. Phones with IPsec move with the address as well ([Phones on a floating address](CLUSTER.md#phones-on-a-floating-address)), and each of them costs the kernel of every server more.
- Calls that were being set up at that moment: they are lost, and the generators have none.
- Policy, charging and carriers. Try each of them on its own first.
- Two sites lost at once. The one that is left cannot tell this from a broken link of its own, and gives the address up.

## 7. Rehearse on one isolated host

`TestRoutedDrill` rehearses the order of events with three processes, each
in its own Linux network namespace. It is off by default. Use a disposable
lab with no external network, an available Go build cache, iproute2, user
and network namespaces, and a high file descriptor limit. Keep production
interfaces and subscribers out of the lab. From the source root **inside
that isolated environment**, run one profile at a time.

```sh
go test -c -o /tmp/app.test ./internal/app
cd internal/app
export GOMAXPROCS=3 HYPERION_LOSS_NETNS=1 HYPERION_ROUTED_DRILL=standard
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  exec /tmp/app.test -test.v -test.count=1 -test.timeout 12m -test.run "^TestRoutedDrill$/^[abc]$"
'
```

| Profile | Active calls | Other phones | Refreshes | Packet interval | Hold before loss and after probes |
|---|---:|---:|---:|---:|---|
| `small` | 12 | 100 | 53 | 20 ms | 2 s and 3 s |
| `standard` | 100 | 1,000 | 530 | 20 ms | 2 s and 3 s |
| `large` | 1,000 | 2,000 | 1,060 | 100 ms | 2 s and 3 s |
| `full-rate` | 1,000 | 2,000 | 1,060 | 20 ms | 2 s and 3 s |
| `five-minutes` | 100 | 1,000 | 530 | 20 ms | 150 s and 150 s |

Use `^TestRoutedDrill$/^a$` for a single run, especially for
`five-minutes`. For that profile run each label separately. Each label
starts a fresh cluster with that name on the highest-priority node.
The fixture reuses the same physical machine, addresses and priority order.
Its default heartbeat and dead interval are 100 and 700 ms respectively.
The product defaults are 1 and 5 s.

1. Register both parties to every call and all other phones against a
   synthetic subscriber database. Check the owner has both answered serving
   legs of every call and both standbys have their replicas.
2. Kill the active process. Schedule a seeded sample of 53% of the other
   phones to refresh at 177 per second. Count all datagrams including
   retransmissions and record write errors separately. Every procedure must succeed within the 30 s
   wave budget. No failed procedure gets a second attempt.
3. Check the successor has the address, bindings and relays. Place a new
   call between two phones that did not refresh. Restart the former owner
   on its own disk, check the replicas again and place another call from a
   refreshed phone to one that did not refresh.
4. Require every original call to stay up without redial, packet observations
   in both directions across all phases, no wrong or duplicate packets, a
   maximum gap of 2 s, and normal hang-up. Check all three nodes for leftover
   calls and media. The phones stay registered until lab teardown.

Read `WAVE`, `TAKEOVER`, `REJOIN`, both `NEW` lines, `CALLS` and `CLEANUP`
alongside the test result. Check packet loss, generator misses and the
longest gap separately. Gaps belong to the phase in which they end. A passing continuity test can still have audible
interruptions. A generator that missed sends cannot substantiate offered
load. These trials use simulated routing, SIP over UDP and plain RTP. They
cannot establish protected-media performance, independent site survival,
a 53,000-phone recovery, capacity or long-term endurance.

### Distinguish an address move from audio recovery

The address timestamp is when the successor logs takeover. It does not tell
you when a phone heard speech again. For each `loss` and `return` phase,
`first_fresh_ms` measures from the marker until a phone receives the first
valid packet sent **after** that marker. Delayed packets from the previous
phase do not qualify. A result requires both directions of every answered
call in the same phase. Check `fresh_directions` against twice the call
count. `longest_gap_ms` remains a separate interarrival measurement. A
unique late packet counts as received and, if a higher frame was received
first, as `reordered`. Compare that count with duplicates, loss and
`missed_by_generator` separately.

For on-net audio through two local relay sessions, the relay can deliver
the intermediate hop in memory. It requires the same nonempty call ID,
media line, explicit bind address and matching learned sockets in both
directions. The ordinary socket path remains for protected, translated,
recorded, generated, held or unconfirmed streams, an active kernel forwarder,
or an update holding either session lock. Each leg keeps its own input,
output and RTP quality counters. `ims_media_rtp_local_packets_total` is
the subset of user-space output packets handed to another local anchor.
Do not add it to the sent total. `LOCAL` reports cumulative counts at the
original and successor process samples and their peak resident KiB so far.

For a **separate** memory experiment, set `HYPERION_ROUTED_DRILL_GOGC` to
a value from 25 to 1000 inside the lab. It changes the Go garbage collection
target of the three temporary IMS processes only. It leaves the generator
and production configuration alone. Lower values can save memory at a CPU
cost. Keep a run with this variable unset, record `GOMAXPROCS`, and compare
the same number of calls and the same packet spacing. Repeat each setting
across all three labels. Keep resource experiments separate from comparisons
of software revisions.

### Check the age of recovered speech

The first packet sent after a marker can itself have spent a long time
in a queue. For each marked phase, `first_timely_ms` also requires the
sequence to advance and transit from send attempt to phone read to be
at most 60 ms. The first eligible packet in **every** direction has to
arrive in the same phase. If a direction lacks evidence, the percentile
summary is omitted. Check `timely_directions` and `fresh_directions`
against twice the number of answered calls. Keep `-raw` for joining.
A single qualifying packet does not establish sustained audio or a
60 ms recovery deadline. Include ordinary gaps, packets never sent and
packets sent but lost in any comparison. The threshold is a lab convention.

On Linux, pass `-ingress` to `lab-calls` to ask for socket timestamps.
For the routed exercises, set `HYPERION_DRILL_INGRESS=1` inside the isolated
lab. Both options are off by default. A packet that took over 60 ms can
already have been late at kernel arrival (`already_late`), cross the limit
between arrival and application read (`late_after_arrival`), or remain
unclassified (`late_unknown`). Those counts add up to `over_60_ms`.
Each packet belongs to the phase when the phone attempted to send it.
Kernel arrival includes sender scheduling after the timestamp, the
simulated route and the entire relay path. The remaining interval includes
socket queue time, scheduling and the read itself.

Compare runs with matching instrumentation. The additional timestamp
and ancillary-data processing costs CPU. The checker compares real time
with monotonic elapsed time at the start and end of each read, allows a
250 microsecond clock tolerance and rejects impossible ordering. It cannot
identify steps that cancel between observations. `samples`, `unavailable`
and `clock_errors` sum to unique arrivals. Unsupported sockets keep the
usual counts. Joins omit `ingress` wherever an input lacks measurements.
A routed exercise that explicitly requests timestamps requires usable
samples in every phase. No new receiver mode is enabled in the IMS.

### Find where the longest read interval occurred

When `-ingress` is requested, `packet_intervals` provides evidence for
each direction aggregated into the marked phases and the complete run.
Each interval belongs to the phase where its second read happened. The
two packets can straddle a marker. This differs from per-packet timing
and loss, which belong to the phase of the send attempt.

- `max_send_ns` is the largest spacing between successive successful send
  attempts in one direction, charged at the second send. `send_pairs`
  counts those intervals. A failed or missed write still counts in
  `missed_by_generator` even when later writes succeed.
- `first_reads` counts initial arrivals. `kernel_pairs` counts adjacent
  unique arrivals with usable timestamps in order. `unknown_pairs` and
  `reversed_clock_pairs` preserve gaps in this evidence. They split the
  chain. No interval bridges across a missing time observation.
- `max_kernel_ns` is the largest spacing among these valid pairs, grouped
  by the second application read. A silent end before hang-up is recorded
  separately as `max_tail_ns` because there is no second packet.
- `peak_read` describes the same two unique packets at each stage of the
  longest read interval. Sequence `skipped` means at least one intervening
  frame was absent from this pair. Sequence `reordered` means the second
  read received an earlier frame. Neither proves the sender stalled.
  The `path` is omitted when reliable paired timestamps are unavailable.

In a measured `peak_read.path`, `attempt_spacing_ns` plus
`to_kernel_change_ns` equals `kernel_spacing_ns`. Adding
`after_kernel_change_ns` gives `peak_read.read_ns`. Both changes are
signed differences in elapsed time, so a receiver catching up can produce
a negative value. The first change includes sender scheduling, network
and relay work. The second includes queuing, scheduling and the read.
The maximum send and kernel intervals may involve other packets.
Never subtract those separate maxima to attribute a delay. Use the
existing `longest_gap_ms` as well, which includes the terminal silence.
A join with older or uninstrumented results omits the missing interval
evidence instead of assuming zero.

### Two controllers with queued laboratory audio

The optional Linux test `TestGuardedRelayPair` combines two full IMS
members with the existing lab supervisor and two media workers. Build
tests with `-tags hyperion_relay_lab`. Use `HYPERION_LOSS_NETNS=1`,
`HYPERION_SPLIT_QUEUE=1` and `HYPERION_GUARDED_RELAY_PAIR=small`
(or `standard` or `full-rate`) in a fresh isolated network namespace.
Follow the [floating address permit](FLOATING-PERMIT.md) conditions.
The parent waits for process exit and removes and checks the old
signalling address before issuing the replacement grant.

In `sequential` the controller is killed and rejoined, then the forwarding
worker dies. In `joint` they die together during the renewal wave.
The supervisor waits for the kernel to release the worker lock. The media
sockets, network namespace and queues survive on one physical host.
Only the current reader may forward. Check the standby traffic counters,
media move, new calls, complete release and stale grant rejection. These
synthetic plain-audio experiments cannot qualify host or network loss,
protected subscriber audio, or a production two-site takeover.


### Test two workers with separate sockets

Use `TestIndependentRelayPair` in an untagged Linux test binary within a
fresh isolated network namespace. Set `HYPERION_LOSS_NETNS=1`,
`HYPERION_DRILL_INGRESS=1` and `HYPERION_INDEPENDENT_PAIR=small`,
`standard` or `full-rate`. Leave all `HYPERION_SPLIT_*` switches unset.
The same rules for controller permission and the same two failure orders
apply. The workers each bind their own sockets in different network
namespaces. A process lock indicates the old worker has stopped, then
the lab router moves its media route. Packets queued in the old sockets
cannot be recovered by the spare.

The test verifies five separate network namespaces, the original route,
a silent spare, the new route and the survivor's identity. A read-only
audit compares both session tokens and all four learned RTP endpoints
for every original call. The first audit runs inside the pre-crash time
budget. The last runs after the second probe call releases and before
the original calls hang up. It extends the measured hold by its logged
duration. By default the standby learns its own addresses after the
move. A match after relearning cannot establish continuity throughout.

To compare preparation against learning at takeover, build the Linux test
binary with `-tags hyperion_relay_lab` for **both** trials. Leave
`HYPERION_TRIAL_PRIME` unset for the control. For the second trial set
`HYPERION_TRIAL_PRIME=1`. Keep the independent pair settings above.
The switch applies only to this test. It is absent from service settings.

During setup the spare binds its own sockets and holds eight readers per
call. The supervisor passes observations from the active worker over the
test pipes. Both session tokens and four learned RTP addresses must match
each original call. The spare must still be silent. A missing, duplicate,
stale or mismatched entry fails the trial. A complete batch lets the spare
prepare the addresses and release its readers before the crash, within
the existing setup budget. Inspect `primed_pairs`, `verified_sources` and
`resumed_readers`. No permission, socket or queued packet is transferred.
The route still waits for exclusion. Fresh calls learn normally.

Use stable, unencrypted PCMA paths whose observed endpoints match the
negotiated addresses. This experiment cannot qualify protected sessions,
a change of source, or a stream of updates between physical sites. To
return to the original trial, unset `HYPERION_TRIAL_PRIME` and rebuild
without the tag.

For workers that have never attached a kernel forwarder, the media relay
skips the associated rule synchronisation when learning a source. Once
attached, the original synchronisation continues for that process, even
after detachment, so previously installed state can be retired. This
requires no operator setting. For a narrow cost comparison run
`BenchmarkKernelSyncUserspace` alone in a fresh test process. Its timing
excludes media I/O and cannot predict an interruption.

Both workers, the controllers, the synthetic phones and the router still
depend on one Linux kernel. This trial does not model a lost machine or
an unavailable route controller. The supervisor requires local process
evidence. Never substitute loss of a heartbeat for confirmed exclusion.

### Check a paused worker before measuring a crash

For a matched pair of independent trials, set `HYPERION_TRIAL_LEASE`
to `ordinary` for the original descriptor allocation or `early` to
reserve descriptor 4 across exec for the first worker. Keep the same
workload, preparation setting and failure order. In both cases the
child owns the same type of process lock. Before starting any calls,
the test stops that child for at least 50 ms, checks it has exactly one
descriptor for the lock file, checks the kernel still reports its PID
as owner and verifies the original route. A premature move fails the
test. The worker then resumes.

Compare the LEASE, DETECTION, MEDIA_MOVE and per-phase packet records.
The lock watcher still has to acquire the lock before moving the route.
Descriptor placement cannot guarantee a particular release order or
replace proof of exclusion on another machine. Leave the variable unset
to omit the pause and use the default allocation. No service setting
changes.

### Two-process crash rehearsal

For an isolated primary and standby, use the same disposable setup as
`TestRoutedDrill` above. After compiling and changing into `internal/app`,
run the following inside the lab. Keep the two- and three-process results
separate. The settings below use synthetic peers and the lab's accelerated
failure timers.

```sh
export GOMAXPROCS=3 HYPERION_LOSS_NETNS=1 HYPERION_PAIR_DRILL=small
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  exec /tmp/app.test -test.v -test.count=1 -test.timeout 12m -test.run "^TestRoutedPairDrill$"
'
```

Start with `small`, then use `full-rate` for 1,000 calls, 4,000 registrations,
1,060 renewals and 20 ms packet spacing. Each of A and B starts as the owner
in a separate run. Require the other to have the complete copy before the
crash. Check the original calls, fresh audio in every direction, new calls
before and after rejoin, a single holder after return, and cleanup with
`nodes=2 calls=0 media=0 moves=2`. There is no third copy during the outage.
The [gateway exercise](../deploy/lab/STANDBY_GATEWAY.md) covers a separate
single-call experiment with protected signalling.

The old process is killed. It cannot keep serving or submit another charge.
A broken link is different. Two disconnected live nodes may both hold the
address. The drill supplies no independent mechanism for stopping the other
owner, and cannot justify unattended takeover or failback.
