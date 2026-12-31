# Ending an existing SIP account call after process loss

A replacement relay may resume encrypted audio even if neither phone can hang up through the replacement server. This optional trial transfers just enough information for the surviving server to forward one verified BYE and return the actual result to the sender. A successful test requires observation at the other phone as well as a 200 response.

## Trial conditions

Use three isolated cluster members with quorum, local Accounts and S-CSCF, the same floating UDP Accounts listener and a built-in relay bound to the same floating address. The originating and terminating accounts must both have registered through the failed member, using separate unexpired UDP flows. Use synthetic accounts, a trusted test network with source validation and no public routes. A UDP address and port alone cannot authenticate traffic on an untrusted network.

After draining, set `cluster.recover_account_dialogs: true` in each member's configuration and restart. The option defaults to false. Keep member configuration and listener names consistent. Only new confirmed calls between ordinary unrecorded, unrated accounts with two locally anchored legs qualify. The local path can include the built-in TAS.

On the original caller's ACK the owner publishes a sealed descriptor of at most 32 KiB of plaintext with a maximum lifetime of 12 hours from answer. It includes identities, routing headers and bindings. Its index includes the SIP Call-ID. Restrict access to the entire cluster and its backups. Media keys remain in the existing media subsystem. A subsequent authenticated in-dialog request on a confirmed leg withdraws eligibility, including after a target refresh. A delayed ACK cannot re-enable it.

The successor checks sole observed address ownership, a live majority with at least three members, the failed process that originally held the address, both media generations, the matching serving dialog, both registration records, the requesting listener and source flow, tags and sequence. It uses the stored endpoint and its own local service listeners, discarding any extra routes from the incoming request. It consumes the exact release revision once. This is a local guard with asynchronous replication. It cannot guarantee consensus during a partition or delivery if a second failure occurs during release.

## Returning member

While the original process remains down, release uses the failed member
and the original binding checks. If a node rejoins during that call, the
successor also requires all of the following conditions.

* It observed a single failed holder for this address when it took over
  with a majority. The process start in the sealed descriptor must match
  that holder. A restart of the successor loses this local history.
* The authenticated returning member has a later start timestamp and
  explicitly advertises standby status for this address. A reconnected
  process with the original timestamp fails this check. A backwards clock
  change can also prevent recovery.
* The successor still holds the address, has a majority and sees no
  competing claim. Giving the address up or observing contention during
  election clears the takeover history.

Older descriptors cannot authorise release through a live returning owner.
The original call stays on the successor. Only arrange a planned handback
when calls have cleared. This check is local to the successor and provides
no distributed fencing for external effects.

## Reproduce on Linux

Run from the repository root with the Go dependencies cached and user and network namespaces available. Use a fresh isolated environment. The test requires a loopback-only network and creates disposable virtual interfaces inside it.

```sh
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  HYPERION_LOSS_NETNS=1 go test -race -count=1 -timeout=180s -v \
    -run "^TestSiteLossProtected(Media|Dialog|Return|LiveReturn)$" ./internal/app
'
```

* The control expects 481 after the original process dies, followed by idle reclamation. That result records failed signalling even though the control passes.
* The enabled test kills the original process during numbered protected media, once for each hang-up direction. Check both packet gaps and losses. Check wrong source, port, tag, sequence, other call and late duplicate refusals. Both endpoint identities must survive. Expect one remote hang-up, three original leg records and no remaining relay, reservation or dialog.
* The live return test restarts the original member from its stale checkpoint while media is flowing, then releases from each side in separate runs. Check for a single delivery and four matching withdrawals across all members.
* The idle return test restarts it after release, checks convergence and stops the successor. Verify a fresh protected call on the two original registrations and rejection of a late release from the first call.
* A missing, expired, displaced or unsupported dialog cannot use this recovery path. Other methods after takeover, transfers, public trunks, mobile access and whole-site failover remain outside this trial.

Drain all eligible calls before disabling the setting and restarting. Remove the new key when returning to an older release. Restore the matching pre-trial state in the isolated lab. Do not rely on older builds understanding the new release metadata.
