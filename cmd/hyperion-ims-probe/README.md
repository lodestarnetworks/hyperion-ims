# Probe measurements for an isolated IMS lab

For a read-only check of a local, offline reservation store, see
[the N5 inventory command](../../docs/N5-RECOVERY.md#offline-standby-inventory).
It never brings up a subscriber or contacts the policy server.

## One finite registration recovery wave

Run this command only in a disposable network namespace with a single, active loopback interface. Run an isolated, test-only IMS and subscriber database there first. Supply a literal IPv4 loopback address and port. The command rejects a shared network namespace with additional interfaces.

```sh
./bin/hyperion-ims-probe lab-reconnect -pcscf 127.0.0.1:5060 \
  -ues 100 -percent 53 -window 300s -seed 123 -ramp 10s \
  -per-socket 4 -concurrency 8
```

Provision 100 disposable synthetic identities beginning at `999700000000001`, with the built-in demo credentials and domain `ims.mnc070.mcc999.3gppnetwork.org`. Each device requests a one-hour lease. Ensure the server grants enough time to span the initial registration and refresh windows. Never reuse an existing account. The probe withdraws its bindings.

1. The probe registers the population over the ramp interval. Each group of four consecutive identities shares one socket in this example. Each identity has its own registration state. An incomplete baseline skips the measured phase.
2. It selects 53 distinct identities and re-registers each once on its original socket. The seed fixes membership and order. The first slot starts at time zero, with equally spaced slots across the window. Number selected is rounded to the nearest whole device. Requests start independently of earlier responses. A slot lost to the concurrency cap, a dispatch delay over 20 ms or the end of the window counts as a generator miss.
3. The probe attempts to withdraw all initially attempted bindings, including registrations that timed out. This uses a fresh ramp and can continue after an interrupt. Recreate the disposable environment after a forced stop or incomplete cleanup.

JSON separates `prime`, `refresh` and `withdraw`. Within each phase, scheduled equals attempted plus generator misses. Attempted equals OK plus failed. Timeouts form a subset of failures. Dispatch lag measures scheduled time to entry into the registration procedure. Successful latency measures from that entry until registration succeeds. Both use a local monotonic clock. A procedure can include multiple SIP messages. A nonzero exit identifies an incomplete run. A missing refresh appears as JSON null.

The default command measures a same-edge registration refresh without testing incoming calls. It does not move devices to a new network or exercise site failover. The next section does that. The limits of 100,000 identities, 4,096 sockets, 64 identities per socket and 256 in-flight procedures bound generator resources. They are not measured capacity figures.

### Burst, retries and incoming calls

```sh
./bin/hyperion-ims-probe lab-reconnect -pcscf 127.0.0.1:5060 \
  -ues 100 -percent 53 -seed 123 -per-socket 4 -concurrency 8 \
  -ramp 10s -window 300s -front-loaded -retries 2 \
  -refresh-timeout 10s -check-inbound
```

Keep the same seed, population, window and percentage when comparing runs. Omit `-front-loaded` for the smooth baseline. The burst schedules the first 80% of the cohort, rounded down, within the first 20% of the window. For 53 devices that means 42 in the first minute and 11 over the next four minutes. One selected device always starts at time zero.

- Each phase records procedures with at least one successful UDP write and those receiving a 401 challenge. Separate counts cover all locally sent REGISTER datagrams including retransmissions, write errors and 401 responses processed by the device. Local writes cannot prove network delivery. Explicit SIP refusals and exhausted authentication challenges count under `registrar_refusals_in_failed`.
- The first refresh report stays separate from `retry_waves`. Only transaction timeouts are eligible for up to three additional procedures per device, disabled by default. Generator misses and explicit rejections stay unresolved. The probe waits for each wave to finish, then backs off for a seeded interval starting at 250–500 ms and doubling each round. It spaces retries at or below the initial average rate. `recovery` counts unique devices separately from total extra attempts. The refresh deadline accepts 100 ms through 10 s. The ramp plus all potential refresh windows must fit within 50 minutes.
- `-check-inbound` requires 2 to 999 devices. Provision consecutive synthetic aliases from `tel:+447700900001` and return each in its device's P-Associated-URI. The next device in the population, wrapping to the first, calls the selected recipient. An absent or mismatched alias prevents dialling. Verification requires the intended device to answer with the matching dialog and receive its ACK. The probe also checks BYE completion and remote release. Call setup gets three seconds and release gets two seconds. A failed release fails the run.
- The optional sequential sweep has a two-minute setup budget. It covers the selected cohort after all refresh waves, including devices with unsuccessful refreshes. Those devices may still have a working original binding. `inbound.still_missing` includes every selected device without proof, including those left untested. The times to 50%, 95%, 99% and 100% coverage run from the first refresh slot to the corresponding verified call and include the sweep itself. An unreached threshold is null. These are upper bounds on observed reachability. They cannot show the first instant a device became reachable, or whether it ever became unreachable. Use the separate audio check for media delivery.

### The wave after a site is removed

```sh
./bin/hyperion-ims-probe lab-reconnect -pcscf 192.0.2.10:5060 -isolated-lab -wait \
  -ues 25000 -first 10001 -percent 53 -per-socket 8 -concurrency 64 \
  -ramp 10m -window 5m -front-loaded -retries 2 > wave-one.json
```

1. The devices register over the ramp. Then the command waits, for up to an hour less the time that the ramp and the waves need. No binding runs out meanwhile.
2. Remove the site, then type a line that says so. The wave starts at once, and the report keeps your words as `mark`.
3. When the site's address moves to another site, the wave uses the same address. When the phones are to use another site's address instead, add `-then` with it. From the wave on every device uses that one, and the withdrawals go there too.

With `-isolated-lab` the rules of `lab-calls` below apply. Run one generator on each host, with `-first` 1, 25001, 50001 and so on. Leave out the identities that a `lab-calls` uses at the same time. The devices whose turn does not come in the wave keep the registration they have. Whether they can still be called shows only in calls to them: `-check-inbound` works for up to 999 devices, and needs `-percent 100` together with `-then`.

## Call timing

In `load-call`, `-duration` sets the arrival window. Each accepted job gets a 30-second setup deadline and an independent 30-second release deadline after `-hold`. A network release during the requested hold counts as a failure. Jobs in progress can finish after the arrival window. The latency summary measures setup for successful jobs. The rate includes the final drain. The command reuses one pair of devices and checks signalling only.

## Paced, numbered two-way media

```sh
./bin/hyperion-ims-probe lab-audio -pcscf 127.0.0.1:5060 -duration 120s
```

Use the same isolated lab conditions as above. Provision the synthetic devices ending in 001 and 003. Keep these identities exclusive to the audio run. The lab must return the callee's synthetic alias `tel:+447700900003` in its registration response. Both devices register and the caller places a single call to this alias. Configure a pass-through PCMA relay at the P-CSCF IPv4 address with separate ports for each device. The probe sends from both endpoints every 20 ms, checks sequence, stream ID, timestamp, source address, port and payload at application receipt, then attempts to release the call and withdraw both registrations.

The duration must be 1 second to 10 minutes in whole 20 ms frames. For two minutes expect 6,000 frames per direction. JSON reports each direction independently. A slot missed by the generator is separate from a transmitted packet missing on receipt. Receivers have an extra 100 ms to drain. The longest consecutive run includes generator misses, losses and arrivals over 20 ms after the scheduled send. Incomplete, duplicate or unexpected media causes a nonzero exit. Late and reordered frames are reported for independent assessment.

All timings come from the same local monotonic clock. Send delay covers scheduling up to the UDP write. Delivery includes both kernel and receiver scheduling. Arrival includes both intervals. Do not add them together. This check does not collect kernel arrival timestamps, measure speech intelligibility, cover transcoding or SRTP, or show multi-host behaviour.

For a direct test of this measurement against the built-in relay, run the following from the repository root in an isolated loopback-only namespace. No SIP, subscriber database or radio is involved in this fixture.

```sh
HYPERION_LAB_AUDIO_TEST=1 go test -count=1 -v -run '^TestPacedAudioRelay$' ./cmd/hyperion-ims-probe
```

## Many calls at once, and a server taken away under them

```sh
./bin/hyperion-ims-probe lab-calls -pcscf 192.0.2.10:5060 -isolated-lab \
  -calls 500 -rate 25 -hold 10m -raw -start 2027-01-04T10:00:00Z > one.json
```

Use it on hosts of their own, so that the load does not share a computer with the servers. Start one generator on each host with `-first` 1, 1001, 2001 and so on, and the same `-start`. A call takes two consecutive synthetic identities from `999700000000001` on. Provision them as above. Each one's registration has to return a number to call, in P-Associated-URI. Without `-isolated-lab` only the loopback address is taken, in a namespace of its own. With it the address has to be private or one of those reserved for documentation, and you state that the network is a lab.

1. Every phone registers. The calls are set up at the rate given and held together. No call is dialled twice.
2. Both phones of every call send a numbered packet of G.711 every 20 ms. What arrives has to be of the right call, from the relay's port, and unchanged. A call whose audio would bypass the relay fails.
3. Type a line whenever you do something to the servers, "edge 1 killed" for example. The report has a part for the time after each line. A packet counts where it was sent, a silence where it ended.
4. In the end the callers hang up every other call and the phones called the rest, at the same rate. The other phone has to be told. The registrations are withdrawn.

| Figure | Meaning |
|---|---|
| `kept` | Calls that lasted until their own phones hung up, with audio both ways to the end. |
| `dropped` | Ended by the network, or one side heard nothing for the last second. Its people would have had to dial again. |
| `not_released` | The audio lasted, but the hang-up was refused or the other phone never heard of it. |
| `longest_gap_ms` | Longest interval between packet observations in each direction, including packet spacing and receiver scheduling. A phone's buffer can change what the listener hears. |
| `missed_by_generator` | Scheduled packets missed through delay or a failed write. `lost` counts packets sent and never received. |
| `transit_ms` | Send attempt to synthetic phone read, in milliseconds. Values of 255 ms or more share one bucket. |
| `first_fresh_ms` | From a local marker to the first arrival sent after it in the same phase. |
| `first_timely_ms` | Same timing, restricted to a forward sequence step with transit at most 60 ms. A single packet qualifies. |
| `ingress` | With `-ingress` on Linux, divides arrivals over 60 ms into already late at kernel arrival, late after arrival and `late_unknown` for missing or unusable timestamps. |
| `packet_intervals` | With `-ingress`, follows the same two packets through the largest read gap. [Compare the send, kernel arrival and read intervals](../../docs/THREE-SITES.md#find-where-the-longest-read-interval-occurred). |

Check `fresh_directions` and `timely_directions` against twice the number of answered calls after each marker. Missing coverage suppresses the respective timing summary. See [speech timing](../../docs/THREE-SITES.md#check-the-age-of-recovered-speech).

The command ends with an error unless every call was kept. For a day or longer add `-refresh 30m`, which renews every registration once in that time. The counters take no more memory as the time goes on.

Join the reports of several generators, each made with `-raw` and with the same marks:

```sh
./bin/hyperion-ims-probe lab-calls-join one.json two.json
```

Joins require the same labels in order. Times relative to a marker use each generator’s own observation. `at_seconds` comes from the first generator. A mark typed after a fault can understate its impact. Keep the original raw files for any further joins. Check timing and loss separately from the command’s exit status.

`-packet 100ms` puts more audio into each packet, and one host can hold more calls. They cost the servers a fifth of the work then, so it says nothing about how much audio a server can relay. What a takeover has to move, the calls and the phones, stays the same. Undisturbed audio shows gaps of 100 to 105 ms.

The limits of 5,000 calls and 200 a second bound a generator. They are not measured figures of any server. Two sockets for each phone need a file limit of about four times the calls.
