# Ending an outbound desk phone call after a server failure

A desk phone can still hear the carrier after its server dies. Without the phone's call record, the replacement can reject a hang-up with SIP 481. The other party then hears silence. This experimental option restores hang-up in either direction for one confirmed outbound call at a time. It defaults to off.

## Scope

Use an isolated cluster with at least three voting members, an active majority, a shared cluster secret, local Accounts and S-CSCF, and the same floating IPv4 or IPv6 address for all of the following.

* The phone's UDP account listener and the UDP trunk listener, with consistent names on every member.
* The built-in relay on the core and carrier sides. Accounts can use `none` or a second built-in relay on that address.

The supported path starts at a directly registered UDP phone on an enabled account with an assigned number and permission to call out. The account must be unrated and unrecorded. The call must have one answer and an ordinary local route through the serving core, optionally through the local originating TAS. The enabled trunk must anchor media, use a numeric IP and port, and have a Contact matching that peer. A challenged trunk keeps its sequence offset. Calls with online charging require `cluster.recover_charging` and the original credit session.

Use identical versions and compatible settings throughout the trial. After draining each test member, enable `cluster.recover_carrier_hangups` and restart. Changing this setting requires a restart. It is independent of `cluster.recover_account_dialogs`. No extra service is needed on a standalone installation.

## What the replacement checks

The original phone's ACK confirms the route. The owner seals the two leg identities, phone registration and flow, tagged headers, trunk translation and media generation identifiers in a separate cluster record. The plaintext limit is 32 KiB. The record expires at most 12 hours after answer. It omits bodies, passwords and media keys. Treat cluster stores and backups as sensitive.

The successor must hold the floating address without contention, see a live majority and verify the failed owner and start time. The [returning member rules](ACCOUNT-RELEASE.md#returning-member) apply. The successor links the precise serving record and active media generations. Taking over the serving leg resumes the original trunk slot and charging so that a background review of lost calls cannot close this leg during conversation.

A hang-up must match the original call, both tags, direction, sequence, current account policy and replicated registration. The phone must send from the registered socket. A carrier request must arrive on the original listener from the configured trunk. The successor rebuilds the route from local services, consumes a single record revision and relays the actual response. The serving core remains responsible for its own media and charging. An optional account relay is detached only while both generations match.

This covers BYE after a single confirmed failure. It does not restore ringing calls, transfers, recordings, hold, renegotiation, expired registrations or arbitrary service chains. A changed binding, missing copy, lost quorum or new owner can prevent recovery. One local revision check does not guarantee external billing exactly once during a network partition. Use separate fault domains for site testing.

## Reproduce in an isolated lab

From a checkout with the Go dependencies already available, use a disposable Linux user and network namespace with only loopback. The tests create synthetic peers and three processes on one host. The test process needs permission to assign addresses in that namespace.

```sh
go test -race -count=1 -run 'CarrierDialog|CarrierHangup|DetachAccount|AccountRecoveryOptions' ./internal/accounts ./internal/app ./internal/config ./internal/media ./internal/scscf
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  HYPERION_LOSS_NETNS=1 go test -v -count=1 -timeout 5m -run "^TestSiteLossAccountRelease(Disabled|Long)?$" ./internal/app
'
```

The enabled trials require the right party to receive the original call's BYE, correct headers and sequence, a 200 response, one pair of original records, one termination per charging session and no remaining relay, slot or dialog. Long calls keep RTP flowing through two lost-call checks. Disabled controls expect 481 without delivery. Check for skips explicitly.

## Rollback

Stop new calls, wait for active calls and their final charging reports, then remove `cluster.recover_carrier_hangups` from the test configurations. Restart each drained member. Before reverting to a build without this field, remove the field even if set to false. Do not restore an older whole configuration. A rollback cannot recreate a lost live dialog.
