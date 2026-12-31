# Investigate a number and review a rollback

Open **Number lookup**, enter the complete telephone number and choose **Look up number**. In a cluster every server is asked for its part of the number's calls, so any of them will do. This reads a snapshot without calling the phone, sending a message or requesting a new bearer. Times are shown in UTC.

## Read the evidence

| Question | What to check |
|---|---|
| Is the phone registered? | Check unexpired contacts, serving member and site. A replica can identify another responsible member. An edge-only result cannot identify the serving core. A current binding does not guarantee reachability. |
| Why did the call fail? | Compare **Last failed call** with **Latest call**. A later attempt may have worked. Use the SIP status and suggested next check. A busy response, cancellation and timeout need different investigations. |
| Was bandwidth reserved? | Authorisation means policy control accepted the media request. Check the access network separately for bearer activation and actual bandwidth. A pending or absent answer remains inconclusive. |
| Did audio travel both ways? | Compare caller and callee packet counts on the same relay leg. For one-way traffic check both senders, negotiated ports and the return route. Even two-way traffic cannot establish intelligible speech. Missing counters differ from measured zeroes. |
| Which servers had the call? | **Path through the servers** lists what each one recorded, from the caller to the phone called: the access edge of each phone, the core that served each of them, and the core at a carrier's address. **Taken over** marks a part that came from another server, which had failed or had handed its address on. |
| Did a server fail? | A lost server is named beside the call if contact with it was lost between five seconds before the call and five seconds after it. Its own records are missing until it is back: the page says how many servers answered and which did not. |
| Was the call charged? | Check the initial grant and the response to the final usage report separately. Reconcile any earlier unconfirmed usage and the actual debit with the provider. |

Each server that answers within two seconds supplies the number's legs among its latest 5,000 completed ones and its current calls, 200 at most. Live call, relay and dedicated edge scans are skipped independently above 4,096 entries. Follow the evidence limits in the result. The registration, the matching events and the configuration versions are those of the selected server. One of an earlier version does not answer for its calls: select it to see them.

The lookup uses the recorded end of the last failed attempt, even if a later call succeeded. If no failure was found, it uses the start of the latest call. It checks the latest 1,000 local events for a matching number in the two minutes leading up to that time. Another attempt may explain a nearby event.

## Check policy and charging by leg

On the latest call, compare **At setup** with **Later records** on the same numbered leg. A forwarded or forked call can involve several different people. The comparison requires the number to match the relevant endpoint on that leg. Hidden or missing legs cannot fill in a blank.

* **Policy** shows the initial decision and the last recorded update at the access edge. A release may follow failed allocation. Pending at close means the edge had no answer on record when the leg ended. Check the access network for the actual bearer, reserved rate and activation times.
* **Credit** shows the initial grant at the caller's serving core. A later cutoff can appear alongside that grant. A refusal during setup has no initial grant.
* **Final usage** is the response observed when that core closed its online charging session. Acknowledged covers the final report only. Rejected means the charging server returned a negative result. Unanswered means no usable reply was received. Unknown means the result could not be classified. Absence of a result may reflect an older server or a leg that did not own the session.
* **Earlier usage unconfirmed at close** means an update still had no answer. Even a successful final response cannot resolve it. Reconcile the original request with the provider before any adjustment. Sending a fresh debit risks counting the same usage twice.

A final reply needs matching command and application, transport identifiers, session, request type and request number. The evidence check accepts a single standard result. When there is a service result, it must cover the exact service and rating group requested. Named services require a matching service result for success. Ambiguous replies, multiple service groups, vendor-specific results or incomplete echoes can appear as **Unknown** even when the provider has processed the report. Check the provider record before taking action.

No price, account balance or settled amount is available here. The comparison adds no charging requests. The termination metric now counts verified negative responses as rejected and unclassifiable responses as errors. A grant that arrives after its requesting call has gone is returned for that session. A new call using the same identifiers cannot inherit it.

When one core takes over an answered call, a late hang-up must still match the same leg, its creation and answer times and both tags. A later grant invalidates work from the previous credit state. If a usage report was pending at takeover, check its original request number and the eventual reply before reconciling the final seconds.

Offline accounting tracks each answered leg separately. During rapid reuse of a call identifier you can see the new session start while the previous session closes. Match billing records by accounting session ID. The surviving answer of a fork can change its callee tag without starting another session. A credit cutoff event means the local leg was actually closed. It does not confirm that both phones received the release.

## Trace a break in audio

Start with **Latest call → Audio continuity**. When two or more legs report media and at least one has usable counts, the table shows incoming packets, the longest measured gap and the estimated number missing for each sender. Read down one column at a time. Use the leg numbers to find the same records in **Path through the servers**. Legs without a media record stay in the path only. The lookup covers at most 24 legs of the latest call. An earlier failed call has its own evidence.

**Audio at the relay** summarises a selected leg. The table never counts that summary as an extra relay. An older report with only a summary can still suggest a next check. **Unknown** means the measurement is absent or inconsistent. **0 packets** means the relay counted none from that sender. **0 missing** means a sampled stream showed no estimated loss. That stream can still contain long pauses.

If one leg recorded packets and another recorded none, check the sender's negotiated media route. If the estimates differ, compare the same RTP stream over the same time interval, including late arrivals. For instance, a loss estimate of three on one leg and five on another might include the same three packets. Adding the estimates or subtracting one from the other would give an unreliable answer. The view singles out a maximum only when at least two values are available and the displayed largest value is unique. A missing server or takeover can leave part of the call unobserved. Check both owners before attributing a break to the switch.

**Max RTP gap** includes normal packet spacing. For a stream sending every 20 ms, an 80 ms gap means the relay went about 60 ms longer than usual between two accepted audio packets. Silence suppression and relay scheduling can increase this interval. The measurement uses the relay's local clock and restarts after a change of source identifier, negotiated call hold, kernel forwarding or promotion from standby. It cannot measure the break across two different owners or indicate what the handset played. A pause still in progress requires another packet before the gap is known.

When a call returns to a previous relay, the first packet starts a fresh sequence on that relay. Packets handled by another owner are outside its loss estimate. If the parties remove a stream, the active relay keeps the counters it gathered up to removal for the local call record. A pause on the audio line interrupts sampling even when video stays active.

The RTP sequence estimate can fall when late packets arrive. Counts can include other media on the same leg. Older reports and paths handled entirely in the kernel may lack measurements. A missing field means the evidence is unavailable.

## Check a configuration change

Administrators can use **Configuration history** to see the latest version saved on the selected server in the 15 minutes leading up to the reference time. The lookup skips consecutive saves with identical contents. Where both versions are available it compares that save with its immediate predecessor and names the call settings that differ. The restore preview separately compares a saved version with the running settings.

Look for a warning if the failed attempt was already underway at the time of the save. A server can save a version at startup or after applying settings. Allow for clock differences between servers. A save time alone cannot establish which settings handled the call or what caused the failure.

For example, if **Routing** changed near a failure, check which server routed the call and use **Simulate a route** to check the current decision. Review the saved rules and any later revisions before considering a restore.

## Read-only API

Administrators and keys with `read` or `admin` can use the lookup. Only administrators can see configuration versions and their timestamps. Use the usual bearer header or an authenticated console session with `X-Hyperion-CSRF: 1`. To select a peer, send `X-Hyperion-Node`.

```http
POST /api/v1/operations/lookup HTTP/1.1
Content-Type: application/json

{"number":"+447700900123"}
```

Send one number in the JSON body, never in the URL. Keep request bodies out of proxy logs. The endpoint rejects query parameters, duplicate fields and extra JSON. It accepts up to 1,024 bytes and 48 input characters. UK `07700 900123`, `0044 7700 900123` and `+44 7700 900123` match the same number. International numbers need 8–15 digits including the country code. Two lookups can run at once per handler. Retry later on HTTP 429.

Results omit raw SIP, contact addresses, other phone numbers, free-text failure messages and credentials. An absent `last_call` or `last_failure` means no matching evidence was found. In a cluster `servers` has how many were `asked`, how many `answered`, and which are `missing`.

The optional fields `max_gap_from_caller_ms`, `max_gap_from_callee_ms`, `lost_from_caller` and `lost_from_callee` appear under `last_call.media` and independently under each `last_call.path[].media`. A positive interval requires two comparable observations. A zero loss estimate is shown only with a sampled interval. Existing media statistics expose `max_gap_ms` under each direction. No packet content is returned.

Optional `last_call.path[]` fields include `policy_initial`, `policy_update`, `credit_initial`, `credit_end`, `usage_final` and `usage_outstanding`. The last field appears only for a known unresolved earlier update. Treat missing fields as missing evidence. Call records use `ro_final` and `ro_outstanding`. They contain no charging session identifier in these fields.

For administrators, `change.during_attempt` is true when the failed attempt started before the nearby save. A verified pair of consecutive versions adds `change.previous_id` and `change.sections`. The list contains only recognised section names from redacted versions. An empty list means no visible differences among the sections checked. A missing list means no comparison was available. This includes an initial save, an older server, missing or damaged history, or either version exceeding 256 KiB. The lookup returns no configuration values or version comments.

## Review a configuration restore

1. In **Configuration → Versions**, open the saved version. Minus lines are saved settings and plus lines are running settings. Check the member, active call legs, changed sections and potential effects on peers. The preview cannot test socket availability or peer connectivity.
2. Resolve blocked changes first. A restore retains current credentials and security settings. A required restart needs a planned drain. For an allowed change, confirm **Restore this version** only after reviewing the impact.
3. The console submits the review token from `GET /api/v1/config/versions/{id}` as `expected` on `POST /api/v1/config/versions/{id}/restore`. API clients should send it too. Omitting it skips stale-review protection. On HTTP 409, reopen the version and review again. Check warnings, persistence, peer state and service health after applying.

## Review a release trial

Follow the [staged upgrade rehearsal](../deploy/lab/STAGED_UPGRADE.md). Open **Configuration → Upgrade trials** and select the JSON report, up to 64 KiB. The viewer checks the reported sequence, probe results and restored backup hashes locally in the browser. Strict Diameter readiness of 503 is expected in this disconnected lab. A rejected promotion remains rejected even after successful restoration. The report is unsigned. The viewer cannot deploy a build or confirm production readiness.
