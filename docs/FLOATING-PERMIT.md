# Controlled transfers of one floating address or a mobile pair

This experimental Linux option is off by default. It lets an operator or a separate controller with independent evidence of shutdown keep a replica warm while withholding permission to take the service address. Both nodes still copy call state. A lost heartbeat, a disconnected link, priority and a fresh boot cannot give an unpermitted process the address.

**The controller is responsible for issuing at most one grant.** Hyperion cannot verify a remote power fence, force a partitioned server to stop, or prevent two disconnected operators from authorising different machines. A controller that cannot exclude the previous owner must leave the backup waiting. A service outage can result. Even an observed shutdown of this IMS instance says nothing about other hosts using the same address.

## Scope

Use this on both members of an isolated test pair with matching software and the same service addresses. Do not enable it one member at a time in an operating pair. A member with the original election may still promote itself. Detection of a conflicting live claim retires the local grant, but disconnected members cannot exchange claims.

The option adds a veto to the existing election. Membership, quorum, drain, copy checks and the kernel leases still apply. In a pair, `quorum: auto` allows a single remaining member to serve with a grant after a failure. With `quorum: on` that remaining member also needs a majority. A joining node that has never met its cluster may still have to connect first. A permit alone cannot make a stale replica current.

The permit covers only the configured floating address or one joint mobile IPv4/IPv6 pair. It does not control unrelated addresses, DNS, peer-specific SIP listeners, public ports, carrier accounts, independent media paths, policy servers or charging. The normal restrictions on recovering charged calls still apply. Account and carrier hang-up recovery still require a cluster of at least three members and a live majority. Mobile call recovery remains incompatible with `pcscf.rx.n5_recovery`. An operator needs separate controls and acceptance tests for these paths.

## Configuration

Add the following setting to the existing cluster section of a lab copy.

```yaml
cluster:
  floating_permit: /run/hyperion-ims/address-control
```

Each host needs a different physical directory on a responsive local filesystem. The same path on different hosts is fine. Use an empty, dedicated directory owned by the service user, mode `0700`, under trusted parents. No symlinks or shared storage. Never back it up or synchronise it. The process holds an exclusive directory lock. Failure to obtain either this lock or the process instance lock prevents service startup. Configuration validation cannot verify the runtime directory. One process must control the service interface. Use a dedicated address that no other service configures.

With a permit, `cluster.quorum: off`, multiple independent address groups and `cluster.mobile_restart_peer` are unsupported. A controlled restart requires fresh authority. Changes to the option, node identity, state directories, heartbeat, failure timer, quorum or address definitions require a restart. Other settings retain their existing validation. Verify both configurations with `-check` before any coordinated restart.

## Control protocol

1. On startup Hyperion removes any address left by its previous run. Once every configured address is locally absent, it atomically publishes `request`. This is one short line containing `hyperion-v1`, the node name, a random boot identifier and a random turn identifier separated by spaces. The boot identifier belongs to this IMS process. After a restart an old request may remain until startup succeeds. Verify that the boot identifier has changed and belongs to the new process. Preserve the terminating newline. An absent, unreadable or untrusted request means stop and investigate.
2. Before authorising the first node, establish exclusive external control of all candidate nodes. Confirm the intended replica, routing, media and registration state. The local filesystem and service user are trusted. The identifiers ensure freshness and are not an authentication boundary. Never delegate write access to a network client.
3. For the single selected process, the controller copies the exact bytes of its current `request` into a new regular file, mode `0600`, owned by the service user. Close it and rename it atomically to `grant` in that directory. Do not append, hard-link, symlink or refresh the file. One grant lasts until observed withdrawal, replacement, invalidation, a conflicting claim or process exit. It has no time-based expiry. A controller crash by itself leaves the owner serving.
4. Check the actual interface and the cluster view. A grant enables candidacy only. The console reports whether a permit is missing or accepted. A held address on a disconnected peer is shown as unknown. An invalid local file or incomplete withdrawal needs inspection. The grant itself never travels through the cluster or console.
5. For a controlled transfer, drain new work and check replica readiness. Retain the original request bytes, remove the old `grant` and wait for a different turn on the **same boot**, plus independent confirmation that the former owner has given up all addresses and cannot reacquire them. Verify local kernel state, routes and service paths independently. Wait for the standby to see the other member waiting. Only then consider a new grant there. A changed request without that external evidence is insufficient.
6. A process can pause between any two operations. An election already in progress may still acquire or renew an address after the grant is removed. A paused process with its grant intact may resume and seek the address again after kernel leases expire. File removal, polling, notifications, a failed ping and the lack of an active claim are never instant proof of exclusion. If a short-lived grant was never observed, its request may never rotate. If the process died, stopped answering, restarted, or local readback is uncertain, require an independent fence and verify that old network leases are gone. A reboot needs a fresh decision even if an old grant file survives. Never use elapsed time alone to transfer service.

Once the election observes the missing grant it retires it, returns the group, moves its listeners and media to standby, and checks local address absence before publishing another request. It verifies the directory and active grant identity, both files’ metadata and both sets of challenge bytes on each check. File notifications wake the election early. Periodic polling remains available if notifications fail. The process refuses a replaced permit directory. Treat that as a startup fault and inspect while stopped. If the addresses persist, investigate the interface and external network manager before trying again.

## Tests and rollback

Run the application tests on Linux in disposable, isolated namespaces. Each full drill needs its own namespace. `TestSiteLossGuardedPair` isolates the link while a protected mixed-family call runs, restarts the unpermitted standby and then reconnects it. `TestSiteLossGuardedTransfer` covers live withdrawal and a killed process with its kernel still present. In the crash trial the test parent can wait for exit and remove residual addresses on the test interface. A real controller needs its own independent means to achieve and verify that result.

`TestSiteLossGuardedPause` stops execution of the owner and withdraws its grant. The standby must still wait after the leases expire. This trial tests a new protected call after the original process resumes and retires the grant. It does not test a call in flight.

### Lose the current owner's access port

Run each path of `TestSiteLossGuardedLinkCut` in its own fresh Linux
user and network namespace with loopback up. Set `HYPERION_LOSS_NETNS=1`
and `HYPERION_GUARDED_LINK_CUT=1`. Run `all` first, then `separate`.
For reproducibility set `HYPERION_LOSS_HEARTBEAT` and
`HYPERION_LOSS_DEAD_AFTER` explicitly, e.g. `1s` and `5s`. Leave these
test variables unset outside the isolated rehearsal.

Both trials cut the active node's virtual switch port during one call
with protected signalling. In `all`, peer traffic uses that port too.
In `separate`, only traffic between the two nodes has an independent
link. The test checks routes before the fault and reads carrier state
on both ends after a matching link event. The supervisor must still
stop and reap the old process, confirm both floating addresses are
absent, wait for the standby's claim checks and verify the current
request before granting permission. The earlier owner must return as
a replica. A link event alone never grants ownership.

Use GUARDED_CUT and PROVEN for the control sequence. The latter is an
upper bound on the claim. Use AUDIO for whole-call loss and SPEECH for
fresh audio from the cut timestamp. The timestamp follows the completed
packet-pair count, so a send in progress can count only in the first
total. The virtual switch and independent supervisor share one kernel.
These tests do not cover a silent failure with carrier still up, a lost
supervisor, a real carrier route or the isolation of a physical site.

The opt-in `TestRoutedGuardedPairDrill` with `HYPERION_GUARDED_PAIR_DRILL=small` or `full-rate` includes the exclusion check during a wave of renewals. Its simulated router, phones and two full IMS processes share one machine. This measures a different workload from the protected single-call tests. Keep the original `TestRoutedPairDrill` as a control. These tests use `HYPERION_LOSS_NETNS=1` inside a new user and network namespace.

To back out, first stop new work, establish an external fence on both candidates and wait for both processes to stop. Verify that all service addresses and routes have been withdrawn. Preserve the test evidence separately. Retire only the dedicated request and grant files while stopped. Restore the previously verified matching binaries and configurations together, with the new field removed. Recheck configuration, permissions, routes and phone readiness before admitting one owner. Reverting to the original two-member election restores its original partition risk. Never permit competing owners during rollback.
