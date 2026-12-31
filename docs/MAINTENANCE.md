# Draining ordinary calls on one member

Use **Cluster → Node maintenance** on the management console. Read access
shows the status. An administrator can review the selected member and start
or end a drain. A drain is local, survives configuration reload and clears on
process restart. There is no automatic restart, forced hang-up or automatic
rollback. Monitor the member directly during the change.

## Before the change

1. Check that another member has spare call capacity and that your ingress can
   direct **new setups** to it. An edge server of the cluster does not avoid a
   drained core: calls that it sends there are refused. Keep existing dialog
   routes, registration paths and media reachable. A readiness probe that also
   removes traffic for established calls is unsuitable for this procedure.
2. Select the member, check its name, choose **Start drain** and confirm.
   Check that readiness returns 503 and liveness remains healthy. An ordinary
   new INVITE received over the network returns 503 while draining. Existing
   transactions retain their retransmission behaviour. In-dialog traffic,
   registrations and internal forwarding continue under the usual controls.
   The drain does not change cluster membership, reroute traffic, silence
   locally originated work or change priority policy. The only floating address
   that it moves is [that of a trunk](#a-core-with-the-address-of-a-trunk).
3. Refresh while existing calls end. Verify the counters settle in consecutive
   observations. A call may have several legs and relays. INVITE transactions
   include retained responses in both directions until their timers expire.
   Pending records include legs collecting final statistics and queued local
   call records. A degraded local record writer prevents a quiet result.
   Outstanding rating requests, active grants, pending completions,
   unresolved grants or a degraded rating queue also prevent a quiet result.
   Pending N5 creates and deletes count as work. The total N5 session count
   includes pending deletes and can include long-lived registrations. A
   nonzero session count needs separate review before a restart, even if
   local calls are quiet. See [N5 recovery](N5-RECOVERY.md).
4. Verify remaining standby copies are protected elsewhere. Check remote
   media engines, policy releases, billing reconciliation, replication,
   registration continuity and other service queues separately. Quiet is
   a point-in-time view of local calls and the built-in relay. It gives no
   guarantee that all external work is complete. A peer failure may activate
   a standby while this member is draining.
5. Keep ordinary new traffic diverted across a restart. Verify the new
   process, configuration, peer links, call probes and spare capacity before
   restoring routing. If cancelling before restart, use **End drain** and
   verify readiness. A restart invalidates any earlier review.

## A core with the address of a trunk

Only the core that holds a trunk's
[floating address](CLUSTER.md#a-carrier-on-a-floating-address) can place calls
to the carrier, for the other cores too, and a drained core takes no calls. It
hands the address to the next core as the drain starts. New calls to and from
the carrier go through that one. The calls that are up go on there with their
audio, and this core counts their legs until they end. Calls that are being set
up at the address fare as when
[the preferred node comes back](CLUSTER.md#5-how-a-floating-address-moves). For
some milliseconds nobody has the address: a call to the carrier in that moment
goes to the rule's next trunk, or waits for the next core if there is none. It
is refused with 503 if no core has the address after two seconds.

The address stays while there is a reason for it. **Activity** on the console
says which:

| What keeps the address | What you can do |
|---|---|
| No other node can take it | Drain one core at a time. The address goes as soon as another core is ready for it. |
| It is not for carriers alone: this server has phones or SIP accounts of its own, or another function listens at the address | Stop the service instead of draining it. |
| The application server has the audio of calls there | The address goes when these calls end. Give `tas.media.address`, which is the relay's address by default, an address of each core's own. |
| A trunk has its listener or its audio at another address | Give the listener and the relay the same address, or the trunk `anchor_media: false`. |
| Emergency calls need it: one could leave by a trunk at the address, or the emergency service may still call back (`emergency.callback_window`) | Give emergency calls a trunk at an address of each core's own. |

As long as the address stays, this core refuses the carrier's calls with 503, and
those that other cores hand to it. The others then try the rule's next trunk. If
you cannot wait, stop the service: the next core takes the address in any case.

A drained node takes a floating address over only if there is no other for it.
Ending the drain does not bring an address back, except with `preempt: true`.

## Management API

Read `GET /api/v1/maintenance` with a read or admin key. To select a
cluster member send `X-Hyperion-Node` with the same member name on both
requests. Do not put commands, tokens or identifiers in query strings.

For a change, send an admin-authorised `POST /api/v1/maintenance` with
`Content-Type: application/json`, the reviewed `expected` value and the
desired boolean. The sample revision is illustrative.

```json
{"draining":true,"expected":"4d29e0e71f5b73d85811cbf7328e89d1"}
```

A 409 means the selected member or revision has changed. On a conflict,
timeout or uncertain response, read the target again and review before
sending anything else. The revision is a concurrency check, never an
authentication credential. Changes emit `system.maintenance` with the actor.
Monitor `ims_call_draining`, `ims_invite_transactions` and
`ims_call_drain_refused`. Refusals count attempts since process startup,
including repeats. A 503 may also have other causes.
