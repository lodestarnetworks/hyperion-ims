# Join two IMS nodes

Start with two idle [service installations](INSTALL.md) on a private network. Use the same IMS domain and distinct node names. Replace the documentation addresses below with addresses assigned to your hosts. Permit TCP 7946 between peers for the TLS cluster link. SIP, Diameter and media need their own routes and firewall rules.

## 1. Prepare each node

Merge these settings into `/etc/hyperion-ims/hyperion-ims.yaml` on the first node. On the second, use `core-b` and `192.0.2.11:7946`. Set `node.site` to the local site on each machine. Keep clustering disabled until the node has its own certificate.

```yaml
node:
  name: core-a
  site: lab
cluster:
  enabled: false
  listen: "192.0.2.10:7946"
  share: []
  pools:
    scscf: scscf.ims.mnc001.mcc001.3gppnetwork.org
scscf:
  name: "sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060"
```

Give both S-CSCFs the same pool name for the HSS. Assign each Diameter function a unique `origin_host` and authorise each peer on the HSS. Advertise SIP listeners reachable from the other node. Use `cluster.sip_listeners` to limit the advertised list if some listeners are local only.

## 2. Create the cluster on core-a

Run `init` once. Back up `ca-key.pem` securely. A node holding that key can admit new members. Cluster files default to `<data.dir>/cluster`.

```bash
cfg=/etc/hyperion-ims/hyperion-ims.yaml
sudo /usr/local/bin/hyperion-ims cluster init -config "$cfg" -name lab
```

Set `cluster.enabled: true` on core-a, then start the cluster link and issue a one-use token.

```bash
sudo /usr/local/bin/hyperion-ims -config "$cfg" -check &&
  sudo systemctl restart hyperion-ims
sudo /usr/local/bin/hyperion-ims cluster token -config "$cfg" -ttl 10m
```

## 3. Join core-b

Transfer the token privately. In a trusted Bash terminal on core-b, paste only the token at the prompt. It is passed as a process argument during the join.

```bash
cfg=/etc/hyperion-ims/hyperion-ims.yaml
read -rs -p 'Join token ' token
echo
sudo /usr/local/bin/hyperion-ims cluster join -config "$cfg" -token "$token"
unset token
```

After a successful join, set `cluster.enabled: true` and add the printed peers under `cluster`, for example `peers: ["192.0.2.10:7946"]`. Keep core-b's own listen address.

```bash
sudo /usr/local/bin/hyperion-ims -config "$cfg" -check &&
  sudo systemctl restart hyperion-ims
sudo /usr/local/bin/hyperion-ims cluster status -config "$cfg"
```

## 4. Verify and plan for failures

`cluster status` reads local files. Check live membership on both consoles under **Cluster** or via authenticated `GET /api/v1/cluster`. Register one test subscriber through each node, check that both registrations appear on both nodes and place a call in each direction.

- `share: []` keeps configuration edits local. Omitting `share` synchronises `routing`, `emergency` and `sip_guard` by default. Subscriber state, including registrations, replicates separately.
- Avoid concurrent edits during a partition. Resynchronise a node offline longer than `cluster.tombstones` (seven days by default) before returning it to service.
- A pool prefers local and same-site members. Defaults mark a silent peer dead after five seconds and allow four seconds for the first response before trying another member. This example leaves floating addresses disabled. Pooling alone gives no assurance that a handset's IPsec connection or an existing call will survive a node failure.

## 5. How a floating address moves

Nodes that list the same address under `cluster.floating` stand by for each other. The one with the highest priority holds it, but for an edge that [does not have all of its phones yet](#phones-on-a-floating-address). Phones, carriers and call audio keep using the same address when another node takes over.

| What happens | What the others do |
|---|---|
| The holder's process ends | Its connections close and its host refuses new ones. The next node takes the address within milliseconds. This does not wait for a heartbeat. If the process crashed or was killed, the service's unit removes the address from its interface at once. |
| The holder's process freezes: it was stopped, starved, or is still writing a core dump | Its own interface loses the address first, then the next node takes it after `cluster.dead_after`. When the process runs again it leaves the address where it is, though its priority may be higher (unless `preempt` is set). |
| The holder's host or network vanishes without a word | The next node takes the address after `cluster.dead_after` (five heartbeats by default). |
| The holder's connections are reset, by a firewall that starts again for example, and it goes on | Nothing moves. The holder keeps the address, and has `cluster.dead_after` to link up again. The others tell each other that they do not know yet, so none of them takes the address on the word of another. |
| The holder is [drained](MAINTENANCE.md#a-core-with-the-address-of-a-trunk) before maintenance | The next node takes an address that is for carriers alone, with the audio of the calls that are up. Any other address stays. |
| The cable or switch port of the holder's interface dies, and it is reached another way | It sees that the interface has no carrier, gives the address up and does not claim it for a while. A fault further away, which leaves its port up, it cannot see. |
| Only the link between the holder and the next node breaks | Nothing moves while another live node still hears the holder. The console and `GET /api/v1/cluster` list that node under `heard_by`. |
| A node loses the majority of three or more nodes, or they stop answering its heartbeats | It gives up the addresses it holds half a heartbeat before the others may take them over, and tells the nodes it still reaches that it cannot take one. It counts answers, so this holds when only one direction fails. |
| A node has a majority again, for example because the third node is back | It waits half a heartbeat before it takes an address that nobody has, and another half for each node that comes before it in priority. Two nodes that cannot hear each other would take it together otherwise. A process that goes on after a freeze of nearly `cluster.dead_after` waits for its turn in the same way. |
| A node has joined the cluster and never reached another node of it, because of a firewall for example | It takes no address, and logs `does not reach any other node`. |
| The preferred node, with `preempt: true`, comes back | It takes the address once it has been up for `cluster.dead_after`. The holder keeps it until then. A P-CSCF [whose phones go with its address](#phones-on-a-floating-address) also waits until it has all that the holder has. While calls are being set up at the address, the holder keeps it for up to 30 seconds more, so that they can be answered. It then ends those that still ring: the called phone stops ringing, and the caller is told that the call failed. Emergency calls are waited for in the same way, but not ended. In the last moment before the move, less than a second, new calls wait for the preferred node, whether they come in or go out. |

Two nodes can have had the same address for a while: the link between two servers was broken, or a virtual machine was suspended and goes on without knowing it. When they hear each other again, the one that took the address last keeps it. It has the calls that began since, and the network sends to it.

Heartbeats take priority over queued replicated data. They can also pass between pieces of a large console reply when both nodes support that protocol. Other large messages and replies with older peers still travel as a single frame. For example, at 5 Mbit/s a voicemail of three minutes holds the heartbeats up for about six seconds, and the holder may let the address go. Give servers at least 10 Mbit/s between them, or a longer `dead_after`. Use the same `heartbeat` and `dead_after` on every node.

**Let a firewall drop what it does not want on the cluster port, or accept connections that are up first.** A rule that answers with a reset (`REJECT --reject-with tcp-reset`) says to the others that the node's process has ended. They take its addresses at once, and it keeps them for some seconds more.

Use three nodes where calls matter: two cannot tell a broken link from a failed node with certainty, and neither can the two that are left while the third is stopped on purpose. Shorter heartbeats now help only in the second case. During a rolling upgrade a node of an earlier version does not say whom it hears, so a broken link to such a cluster is settled as in a cluster of two.

**The interface has the address on loan.** Several times a second the holder tells the kernel to keep the address for a few seconds more. `ip address` shows it as `dynamic`, with a `valid_lft` of 3 seconds at default settings. When the process can no longer do this, the kernel removes the address. The kernel counts in whole seconds and can be one late, so keep `cluster.dead_after` at least two seconds longer than `cluster.heartbeat`. With less, the interface of a frozen node can have the address for up to two seconds, part of them beside the next holder's.

A process that runs again before the others take over puts the address back at once and logs `floating address was gone from its interface: put back`. The same line appears when something else on the host removes the address. Linux 6.8 does so by mistake now and then, when another address on the host runs out at that moment.

**Leave floating addresses out of the host's own network settings.** An address that you or another tool put on the interface has no such limit, and Hyperion does not give it one. After a crash it stays there until the service starts again. As before, the service removes it when it starts and when it gives the address up.

**Run `sudo hyperion-ims install` once after an upgrade.** The unit of earlier versions does not remove the address after a crash, and the interface then keeps it for some seconds beside the next holder's. A unit of your own needs the line below, with your paths. The command needs `CAP_NET_ADMIN`, as the service does. It removes only addresses that the service had taken, and none while the service runs.

```ini
ExecStopPost=-/usr/local/bin/hyperion-ims -config /etc/hyperion-ims/hyperion-ims.yaml -release-floating
```

Measured in the lab with three processes on one computer, encrypted audio and the default one-second heartbeat, killing the holder's process interrupted the audio for a median of 60 ms (95th percentile 140 ms). The same trial on the previous build gave 780 ms and 1,100 ms. The host was heavily loaded and shared with other work. In a quieter spell 18 of 24 streams lost one 20 ms packet and the rest two: the standby had the address 1 to 2 ms after it noticed the loss. Measure again on your own network.

Those trials took the network of the killed node down with it. With the network kept up, as on a real host, and default settings, the address left the interface of a killed process after a median of 52 ms under its unit (at most 230 ms) and 3.0 s without it (at most 3.1 s), in 30 runs each. The interface of a frozen process lost it after 2.0 to 3.9 s and the next node took it after 5.0 to 6.0 s. In 60 of 60 runs no two interfaces had it at the same time. On the previous build a killed process left the address there until the service started again, and a frozen one kept it beside the next holder's for as long as it was frozen.

### Sites joined by routers

Servers on one network segment move an address by announcing it there. Separate sites have no such segment. The network's routes have to follow the address instead, and routing software on each host sees to that.

1. **Give the address an interface that leads nowhere**, on every host that stands by for it: `ip link add site0 type dummy && ip link set site0 up`. Make it permanent in the host's network settings, without the address.
2. **Name it with its full length** in the configuration of these hosts, with a priority for each:

   ```yaml
   cluster:
     floating:
       - address: 198.51.100.10/32
         interface: site0
         priority: 200
   ```
3. **Have the host's routing software announce what is on that interface** to the site's routers, over BGP or OSPF. In BIRD that is a `direct` protocol for `site0` whose routes are exported to the neighbour. Hyperion adds the address when the node is elected and removes it when it lets go, and the route follows.
4. **Let the routers notice a dead site quickly**, with BFD for example. A site that vanishes withdraws nothing. Until its neighbours give it up, they may go on sending there.

The time without audio is what the slower of the two takes: the cluster (`cluster.dead_after`, five seconds by default, as nothing else tells that a silent site is dead) or the routers.

An edge server has one address for its phones and its audio. For three sites that each have phones of their own, give each site an address, and run an edge for each of the three at every site: one that serves, and two that stand by for the other sites. All of them and the cores form one cluster. The phones have to reach each address over every site's network.

Tried in the lab with three nodes and routes that the trial itself moved, with a 100 ms heartbeat: killing the serving node left the phones without audio for 41 ms at the median and 220 ms at most, in 16 runs. No routing software and no real links were part of it.

### A carrier on a floating address

A carrier often knows its customer by one address. Put the listener that a trunk names (`routing.trunks[].listener`) on the floating address, with the relay of the calls (`media.builtin.address`), and list the address on every core.

| | With the trunk's listener on a floating address |
|---|---|
| New calls | Any core takes them. One that only stands by for the address hands the call to the core that holds it, which places it and has the audio. The first core goes on serving and charging the caller. Text messages and calls to a voicemail platform behind the trunk go the same way. |
| Limits and health | `max_calls` and `options_ping` count at the core that holds the address. When the address moves, the next core counts the calls that go on as well. When that core refuses a call, the first one tries the rule's next trunk. |
| Draining a core | The core that holds the address [hands it to the next one](MAINTENANCE.md#a-core-with-the-address-of-a-trunk) first. Calls to and from the carrier go on through that one. |
| Registration | Only the core that holds the address registers with the carrier, from that address. The next one registers as soon as it has it. A core that stops leaves the registration in place. |
| Call records | A call that was handed over has two records of the S-CSCF: leg `orig` at the core that served the caller, with the charging, and leg `exit` at the one that placed it, with the figures of the audio. When a subscriber's number rings several others, each of those has records of its own in the same way. Its `orig` record names the caller's one under `within`. |
| Losing a core | Either of the two can fail at any time after the answer of a mobile phone's call. The audio goes on. Both parties can hang up or put the call on hold, and the relay's ports are free when it ends. A SIP account's call is [different](#6-calls-that-lose-their-core). |

Cores hand calls over through their own addresses, so a core that stands by needs no access to the carrier's network. Upgrade every core first: one of an earlier version places no calls for others.

**Recordings stay where they were made.** The next node goes on recording a call that a routing rule, a SIP account or an operator has recorded, in a file of its own. A call that was recorded only because of `media.recording.all` goes on being recorded if the next node has that setting, too. The call record and the console name each part with its node. The first part can be played as soon as its node has given the address up or has stopped, and after a crash once the service has started again. A node that cannot go on recording a call says so in the log and with a `call.recording` event.

A console can fetch up to 47 MiB of a finished recording from another node. For a larger file use the console on the node that holds it. The remote node checks permissions and records access once per request. It can refuse an oversized full recording before copying its contents into a reply. The existing buffer limit still applies if the file grows.

When the requesting node advertises support, the sending node divides a large reply into 128 KiB pieces of its encoded body. Heartbeats and their answers can go between pieces. A reply belongs to its own request and connection. A cancelled request or a closed connection releases incomplete data. The console receives the complete reply or an error. There is no automatic retry of a forwarded operation. If either endpoint predates support for pieces the reply still travels in one frame. No setting or heartbeat timer changes.

With two current peers the caller also advertises `reply_binary`. After authentication, pieces carry the same body bytes under a short binary header. This saves a JSON encoding and decoding pass on the connection. A peer supporting only the earlier piece format still gets JSON pieces. Only the newer sender spaces the start of successive pieces, by at least 1 ms for binary or 3 ms for JSON. A slow write counts towards the interval. Heartbeats can interrupt the wait. This reduces queued data ahead of an urgent update about a failed server, but already written data still goes first.

A full 47 MiB recording uses about 502 pieces. Even on a fast link, allow at least half a second for those binary pieces or about 1.5 seconds for JSON pieces, plus processing time. Other ordinary messages and flushes on the same link stay behind the reply. Avoid starting bulk downloads during planned maintenance. A short flush deadline can expire. Cancelling a request frees incomplete data at the caller but does not recall bytes already queued by the sender.

The Cluster page shows **Cluster requests since startup** for this node. An unavailable connection means there was no link or the request could not be queued. An interruption means a connection closed while waiting. A large reply counts as received when the node finishes decoding it, even if its content reports an application error. The binary count is a subset of completed large replies. Older nodes may omit it. Discards include cancellations, rejected fragments and decoding failures. The heartbeat count includes both requests and answers sent during a large reply. A single incident can affect more than one count. The totals contain no recordings, filenames or phone numbers. They are also available under `status.replies` on the authenticated cluster endpoint.

**Calls do not wait for the recordings' disk.** While it does not answer, a recording keeps up to ten seconds of what is said. What comes after that is missing from it, and the log and a `call.recording` event say so. They also do when a call lasts longer than a recording can, which is eight hours.

**Switching recording off ends the recordings that are running.** `media.recording.enabled: false` does so at the node where it is set, and says how many there were. What was said until then stays as a complete file, which the console goes on playing. No other node goes on with these calls. Switching `media.recording.all` off does the same for calls that were recorded for no other reason. Every node has its own settings: change them on each one that records.

**The retention does not depend on that.** Files older than `media.recording.retention_days` are removed while recording is off, too (0, the default, keeps them all). In the same way, recordings that a crash has cut off are completed at the next start.

**Nodes can share a directory for recordings**, on a network drive for example. A file that is being written ends in `.part`. Only its own node completes it, and does so after a crash once the service has started again. The other nodes leave it alone until nothing has been written to it for twelve hours.

**A trunk at an address of each core's own needs `anchor_media: false`** as long as the relay is on the floating address. Only the core that holds that address has a relay then. The others pass over a trunk that anchors its calls and try the rule's next one. They refuse a carrier's incoming calls to such a trunk with 503, so that the carrier can try another of your addresses.

**Emergency calls are not handed over.** The core that gets one places it itself. Give them a trunk with a listener on an address of each core's own, with `anchor_media: false`. With `anchor_media` on and the relay on the floating address, an emergency call through a core that stands by is answered, and neither side hears the other. If the carrier needs the relay, put it on an address of each core's own (`media.builtin.address`). The audio of every call then ends with its core. Test emergency calls through each core, in the way your carrier allows, before you rely on them.

### Phones on a floating address

Phones know their P-CSCF by its address. When the node that has the address fails, another takes it and the audio of the calls goes on. By default that node knows none of the phones and has no part of their calls. It refuses their hang-ups, and calls to and from them fail until they register again, which can take days.

For a pair with an independent controller, the optional [floating address permit](FLOATING-PERMIT.md) can keep an unapproved standby from taking an address solely because the link failed. It requires external fencing and a fresh grant for every new process.

**A broken link between two nodes can leave both holding the phone address.** With `media.builtin.timeout_action: release`, a quiet relay keeps the ports of a call the other edge may still carry. This also protects a promoted copy with no local phone registration or call record. Once the address has a single known holder again, a relay whose timeout was deferred gets a fresh timeout for packets to arrive. A held call uses the hold timeout. During a prolonged split, those ports can stay occupied. This does not settle ownership or recover phone signalling.

With this setting the next node has the phones and their calls from the moment it has the address:

```yaml
cluster:
  recover_mobile_calls: true
```

| With `recover_mobile_calls` | |
|---|---|
| Calls that are up | They go on as if nothing had happened. Either side can put the call on hold and take it back, change the codec, refresh the session and hang up. The audio stays at the relay all the time, and a withheld number stays hidden. A phone that was on hold stays so, without the announcement (`media.builtin.hold_audio`). A phone gets the answer to such a change when the news is on its way to the nodes that stand by. |
| The end of a call | The node that has the call when it ends releases the voice bearer and writes the edge's record, each once. If it is lost while it does so, the next one does the rest within 20 seconds. One that is killed right after it has written a record cannot say so any more: the next one writes the record again, with the same `key`, `answered` and `ended`. The record has the times from the start of the call. Its figures about the audio count from when that node took over. |
| Calls that nobody hangs up | The next node ends a call without audio after `media.builtin.timeout`, and one whose voice bearer the network has lost where `pcscf.rx.release_on_abort` is set. It does so only for calls that no other node can have. |
| New calls | Calls to and from the phones connect before any of them has registered again. |
| Calls that ring | They stay with the node that they began at. When a preferred node comes back, the address goes to it once they are answered. Those that still ring after 30 seconds end: the called phone stops ringing, and the caller is told that the call failed. A node that is stopped on purpose ends them at once in the same way. A node that fails cannot do so any more, and they are lost. The caller hears it ring until one side gives up, and somebody who answers hears nothing. |
| Registering and deregistering | A phone gets its answer when the news is on its way to the nodes that stand by. Its registration is known there if the node fails an instant later. A phone that has deregistered does not come back when the address moves. |
| Phones registered with IPsec | The kernel of the next node has their security associations before the node has the address. The phones go on with them. |
| What the next node checks | The same as the one before it: the address and port that a request comes from, the security association where there is one, the route of its call, and its registration. |
| Standing by | A node that stands by answers for none of these phones and ends none of their calls. It lets no registration run out and releases no bearer. When the address goes to another node, the phones and calls go with it. |
| Stopping a node on purpose | The node waits for another one to catch up, for up to eight seconds by default. The calls that are up go on there, as after a failure. No phone is told, no bearer released and no record written on the way. When the policy server has not answered yet for the bearers of a call, the node waits for that and tells the next one, which has the address meanwhile. It waits for five seconds at most. |

**What it needs**

- The setting on every node that lists the address under `cluster.floating`, once all of them run a version that has it. A node without it takes the address all the same and knows nobody. The console's getting-started list says so under *Another node for the phones*.
- Use a single floating address or [one IPv4 and one IPv6 address together](#dual-stack-mobile-recovery) for every listener, the IPsec addresses and both sides of the built-in relay. Run `hyperion-ims -check` on every configuration before starting.
- The same P-CSCF listeners on each of these nodes and, with IPsec, the same protected ports and SPI range (`pcscf.ipsec`). A phone that another node could not protect is not known there. Leave the SPI range wide, as it is by default. Each node begins at another place in it, so that two that have lost each other do not give the same SPI to two phones.
- Memory at each of these nodes: about 2 KB for each phone and 5 KB for each leg of a call. A call between two phones of the edge has two legs there. With IPsec the kernel needs what the security associations of all phones take, as at the node that has the address. The records are encrypted with a key from the cluster's secret, go only to nodes that stand by for the address, and are never written to a disk there. With IPsec those of the phones contain the keys of the associations.
- Three nodes, as everywhere where calls matter. In a cluster of two that breaks apart, both nodes have the address and the calls. The phones reach one of them, and the other cannot know that. So for as long as a node of two is out of sight, the other ends none of the calls by itself that were up when it was lost, and keeps their audio at its relay, also if they have gone silent. When a registration from before the loss runs out there, it does not end the phone's session at the policy server: the phone may be registered at the other node. If it has gone for good, that session stays until its connection to the network closes. When the host of the lost node says that the process has ended, none of this applies. When the two hear each other again, one of them keeps the address, and goes by what each phone has told last, whichever of the two that was. For a phone that has told both something the times decide, so keep the clocks of the nodes right to within a few seconds.

For a single address, turn it on one node at a time, as for an upgrade. Dual-stack recovery requires a coordinated change. Until every node has it, a move of the address is as it was before. The nodes sign the routes of phones' calls with one key from then on. Each keeps its earlier key beside it, so that calls begun before are still known. The earlier key counts for as long as a registration can last (`scscf.registration.max_expires`, about a week by default), and for nothing after that.

A node that comes back gets the records from the others. With `preempt: true` it asks for the address when it has all of the phones and calls that the holder has, with their audio, and its kernel has the security associations. When it cannot tell within a minute whether it has everything, it asks all the same and logs a warning.

**If the holder fails meanwhile, a node that has everything takes the address before one that has not, whatever their priorities are.** One that lacks only a few phones, as its kernel has refused them, comes in between. The priority decides among those that are alike. If no node has everything, the first of them takes the address with what it has. A phone or a call whose record is still missing then is unknown until that comes. A node of an earlier version, or without the setting, does not say what it lacks and ranks with those that have everything. The console shows a node that is not ready as *catching up*, and `GET /api/v1/cluster` lists it with a negative priority for as long.

**Restart one edge after the other, and look whether the last one is ready before you go on.** The console then shows its floating address as *standing by*, no longer as *catching up*, and the node logs `this node has all of the phones and calls of the P-CSCF's address`. `GET /api/v1/cluster` has the figures: `ues` in the `stats` of the node that has the address, and `standby_phones` in those of the others.

**Allowing more time for a planned stop**

While the live standbys catch up, the edge keeps serving its phones. It starts to give up the address as soon as a standby is ready. If there is no live standby for the address, it skips the wait. If the wait expires, the log reports how many phones this edge had and how many the next one has. Missing phones have to register again.

With `cluster.recover_mobile_calls` enabled, `cluster.mobile_handover_wait` sets one time limit for closing the console and checking all the standbys, measured from the stop request. The default is eight seconds. Omit the setting or use `0s` to keep that default. A site with many phones can choose `8s` through `2m`. This setting is local to the node. It takes effect on reload and leaves crash detection unchanged.

**Raise the service stop timeout first.** The supplied systemd unit allows 15 seconds for the entire stop. After the handover the process still has to finish work with policy servers, close connections, save state and finish recordings. Allow time for that too, or systemd may kill it during shutdown. For example, for a one-minute handover, use `systemctl edit hyperion-ims.service` to add this override, allowing another 30 seconds for shutdown. Check the effective timeout with `systemctl show hyperion-ims.service -p TimeoutStopUSec`.

```ini
[Service]
TimeoutStopSec=90s
```

Then add `mobile_handover_wait: 1m` to the existing `cluster` section, check the configuration and reload it. Measure the time to close on your hardware before rolling the change out. Remove the key before rolling back to a version that does not recognise it. Keep the longer service timeout until the node has stopped.

**The policy server**

The next node goes on with the voice bearers that the lost one had asked for: it changes them with the calls, and releases them.

| | |
|---|---|
| N5 | Any node can ask for a session at the PCF that has its address, and the records have that. Put the floating address into `pcscf.rx.notify_listen` and `pcscf.rx.notify_uri` on every node that lists it. The PCF would tell the lost node otherwise when the network has lost a bearer. The console's getting-started list warns of that. |
| Rx | A session belongs to the Diameter name that opened it. Give each node a name of its own (`pcscf.diameter.origin_host`) and make all of them known to the PCRF. While the node with the name is there, the others speak to the PCRF through it, and it passes on what the PCRF says. When it is gone, the next node asks in its own name. A server that goes by the session alone accepts that. One that does not keeps the bearer as it is until the node with the name is back, and that releases it, up to a day later. Try this with your PCRF before you rely on it. |
| Rx, after a restart | With the setting the P-CSCF sends no Origin-State-Id any more. A new one after a restart tells the PCRF that all sessions of the node are over, and other nodes may go on with them. So a PCRF does not clean up by it either: a bearer that no node knows of stays until the phone's connection to the network closes. That can be one of a call that was being set up when its node was lost, or of an emergency call. |

**What it does not cover**

| | |
|---|---|
| Phones on TCP, TLS or WebSocket | Their connection ends with the node. On a new one a phone can hang up, and call if no other phone shares its address. A call in the first two seconds after the loss waits until these are over. Calls reach it when it has registered again. A call of a browser has no audio any more, and ends after `media.builtin.timeout`. |
| What was on its way | A call or a registration that was being set up is lost with a node that fails, and so is a change of a call that was up. The phone may get no answer to it. |
| Emergency calls | They are not handed over. When their node is lost, the audio goes on and both sides can hang up. Hold and another codec are refused with 488, there is no record at the edge, and the next node does not release the bearer. The relay's ports are free when nothing has come for `media.builtin.timeout`. The same goes for a call whose record had not left the host when that vanished. |
| Packets that somebody has recorded | With IPsec a node takes no packet twice, and it tells the others which packets of a phone it has had: when the phone registers, and a tenth of a second after it has called somebody or sent a text. What came after that, the next node would take once more from somebody who has recorded it, until the phone has sent some thirty packets more. These are requests within a call, as a rule, which are refused once the call is over. A call or a text can be among them only if it came in the last moment before the loss. |
| rtpengine, and `pcscf.rx.n5_recovery` | Neither can be used together with the setting. |

Measured in the lab with processes on one shared and loaded computer:

- When the edge's process was killed, a phone's next request in its call got through after a median of 13 ms (95th percentile 173 ms, 36 runs). When the edge fell silent instead, it took a median of 6.0 s with the default `cluster.dead_after` of 5 s.
- In 112 runs the edge was killed as soon as a phone had the answer to its registration, and in 429 as soon as a caller had the answer to its call. The next node knew the phone, and had the call with its audio, every time. In 46 runs it was killed as soon as a phone had the answer to its hold. The next node knew that the call was on hold, every time.
- With 300 calls up, the next node had the address 46 ms after the edge's process was killed, and all of the calls 19 ms later (medians of 32 runs). With 1,000 calls it was 146 ms and 53 ms (14 runs). The calls' records did not hold the address up: with the phones alone it took 44 ms and 134 ms. None of the calls was lost.
- The caller had the answer to a call after 6.1 ms. With the phones alone it was 5.6 ms.
- A phone that put its call on hold or took it back had the answer after 2.2 ms with one node standing by, and after 2.3 ms with two (means of 25 runs with 300 changes each). When the answer did not wait for the copies, it was 2.0 ms and 1.8 ms. It waits for 10 ms at most at each of the call's legs.
- A node that had just started had the records of 100,000 phones after 5 s. A call at the edge went on meanwhile, and no address moved. With so many phones a killed process takes longer to end: its address moved after 50 to 95 ms, not after 5.
- With 60,000 phones the edge was killed as the preferred one had just started, with 7,888 to 11,596 of the records. The third node, which had all of them, had the address after 170 to 253 ms (6 runs). When the edge was stopped on purpose instead, with nobody else standing by, it went on for 5.0 to 7.4 s and handed all of its phones over (6 runs). An edge that had itself started a second before, and still had to tell of the phones on its disk, mostly did not get done within the eight seconds: the next one had between 38,184 and all of them (24 runs).
- 1,000 phones with IPsec were ready at a node that had just started after 0.4 s. The kernel takes most of that time. By that, 100,000 would take about a minute, which has not been tried.
- A registration cost the edge 0.55 ms of processor time without the setting, 0.71 ms with it, and 0.08 ms more for each node that stands by. With IPsec and one node standing by it was 0.67 ms without the setting and 0.94 ms with it.

#### Stopping just after a phone deregisters

The edge keeps the phone's security associations for the usual five seconds so the protected reply can arrive. A graceful stop now starts the remaining Rx and N5 signalling releases for withdrawn contacts before leaving the cluster. Only the contact that still owns a session may release it. The shutdown waits up to five seconds for outstanding policy work, sharing that deadline between cluster departure and the local stop. Check the logs if a policy peer is slow or unavailable. A forced process kill cannot flush work in memory.

The Linux test `TestSiteLossDeregisterStop` exercises a protected call, deregistration and an immediate stop. The other phone must keep its own policy session and remain registered at the new edge.

#### Coordinated restart of two mobile edges

Prefer a rolling restart with one edge still serving. If both processes must stop, a fixed pair can recover eligible registrations from the last owner after a planned outage. The registrar and policy service must stay available. No calls can pass through stopped edges. Finish active calls before the outage.

This is experimental and off by default. Both edges need the same supported build, `cluster.recover_mobile_calls: true`, matching protection settings and the same floating address or IPv4/IPv6 pair. Set `cluster.mobile_restart_peer` on each to the **other** member's exact `node.name`. Use only two claimants for this address group. Keep normal quorum, lease and fencing rules. Give each member stable, private, writable data and cluster directories with atomic replacement and a working instance lock. Do not share or clone them. Check both configurations offline. Enabling this requires a restart and fresh registrations.

1. Stop new traffic and let calls and registration changes finish. In the console check **Coordinated phone restart** on both edges. Confirm the current owner and a standby that has directly heard that owner. A standby that tried to take the address during this run cannot serve as the witness. A green check describes the current state. A later error can still prevent recovery.
2. Stop the confirmed standby gracefully, wait for it to exit, then stop the owner gracefully. Allow enough time for handover and shutdown. Keep the operating systems and their network state running.
3. Start the pair together. The last owner needs a fresh two-way exchange with the same standby within `cluster.dead_after` of readiness. If confirmation is missing, the owner discards the saved phones. The standby can wait one additional `dead_after` for its last promise to expire before competing. Normal election rules still apply. Check the address owner, protected phone counts, policy sessions and two-way audio before resuming traffic.

**How the checks work**

Each process consumes a one-use receipt from `data.dir/pcscf-restart.json` and a matching copy from `cluster.dir/pcscf-restart.turn`. The cluster directory defaults to `data.dir/cluster`. The receipts bind the node names, address group, role and ownership period. The owner also authenticates the exact final `pcscf-ues.json`, even if empty. The receipts contain no phone details or traffic keys. Protect the phone table as subscriber data.

An interrupted shutdown, outstanding registration at departure, uncertain ownership, a missing or changed receipt, or a failed address operation can require fresh registrations. Expired contacts are discarded. Protected contacts need the expected Linux associations and policy rules in both directions. A reboot that loses those associations requires fresh protection. Addresses and receipts cannot recreate the keys.

**Rollback and backup restores**

A matching restore of all old files on both nodes can replay old evidence. Before restoring directories, changing identities or reverting, take both edges offline and allow phones to register again. Securely set aside `pcscf-ues.json` and both receipt files on **both** edges, including any restored copies, before starting either one. Remove `cluster.mobile_restart_peer` on both sides to disable the feature. Keep the rest of the current operator configuration and validate both files with the intended builds. This release refuses a non-empty table alongside a restart marker when disabling the option. Earlier builds have no such guard.

The Linux test `TestSiteLossMobileRestart` exercises protected registrations, a withdrawn contact, console checks and a new call over IPv4 and IPv6 using simulated Rx and N5 services. A separate run replaces both network namespaces and requires fresh registration. These are process restart tests on one lab host. They do not establish independent site survival.

#### Finished mobile call records

When a mobile call ends, each edge keeps a short record so a late copy cannot revive the call. The record includes the exact audio session generation. This lets a returning server release the old relay without touching a newer call that has reused its address and ports.

New peers exchange a compact form of this record. Each connection negotiates support when it opens. A peer that does not advertise support receives the original JSON form, including when it joins after the call ended and asks for missing records. Existing JSON records remain readable. This compatibility applies to the record format only. Dual-stack address pairing still requires upgrading all members first.

#### Dual-stack mobile recovery

This experimental mode uses the existing `cluster.recover_mobile_calls` switch, off by default. A single server needs no changes. On a dual-stack edge, the two floating addresses use one election and one set of phone and call records. Both claims carry a `together` field naming the other address. IPv4 identifies the group even when IPv6 is listed first.

**Prepare the entire cluster first.** Upgrade every member, including witnesses that pass on other nodes' claims, before pairing any addresses. Earlier versions cannot preserve the pairing. Plan a coordinated maintenance window to move between single and dual mode. Do not overlap independent claims and paired claims. An upgraded member refuses to take an address while another active claim disagrees about the pairing. A mixed configuration can therefore interrupt service.

1. Give the P-CSCF listeners exactly one floating address of each family. List both under `cluster.floating` on each participating edge. Use the same priority and `preempt` value for both entries on that node. Set priorities across nodes as usual. The interfaces may differ.
2. Set `pcscf.core_listener` to a listener of the family used to reach the core. With IPsec, list both addresses in `pcscf.ipsec.addresses`. Keep the protected ports and SPI ranges for each address identical across the edges. The console checks both families.
3. With built-in media, use the floating IPv4 address for `access`, the floating IPv6 address for `access6` and an address of the pair for `core`. The default relay address can supply `access` or `core`. Keep names, addresses and port pools consistent on all edges. The standby checks the address pair and the socket bindings of the copied media. Keep `pcscf.rx.n5_recovery` off.
4. Confirm both addresses have the same holder and that the other nodes have the phones, call legs and media copies. The cluster check **Another node for the phones** reports an incomplete pair. Test a call in each direction, hold, resume and hang up before accepting the change.

A standby that could not restore a paired mobile audio session reports that it is behind. It cannot ask a healthy holder to give way, even if the usual catch-up timeout has expired. Check for incompatible interfaces or unavailable relay ports. A successful restore, withdrawal or expiry of the affected record clears the failure. If no better candidate remains after a crash, the standby can still take the addresses. Calls with missing audio copies can lose audio in that case.

The operating system adds each address separately. The application keeps incoming network signalling on both addresses closed until it has acquired both. If the second acquisition fails it releases the first. If a held address disappears, it tries to restore it and gives up the group if the address cannot be restored. Neighbour discovery, link failure detection and fencing still take time. A silent link failure waits for the cluster failure detector. Do not shorten that timeout based only on a process crash test. See the two-node limits above.

To revert, stop new traffic and let existing calls end. Stop the participating edges in a coordinated window before changing their address groups. Remove the recovery setting or restore the previous single-address layout consistently on all participating nodes, check the configurations and restart. Changing a group requires a restart. The phone and call records of the pair cannot be read as single-address records. Allow phones to register again. Keep current operator settings in place.

The Linux test `TestSiteLossEdgeDual` in `internal/app` uses isolated network namespaces, simulated phones and real kernel IPsec. In an expendable sandbox with all dependencies available, run the following from the checkout.

```sh
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  HYPERION_LOSS_NETNS=1 go test -v -count=1 -timeout 5m -run "^TestSiteLossEdgeDual$" ./internal/app
'
```


## 6. Calls that lose their core

When the core that set a call up fails, the call goes on. The first request of the call that another core gets, a hang-up included, makes that core its owner: it writes the call record and can end the call, from the console as well. Requests on their way to the failed core, and the acknowledgement of an answer, move on as soon as the others are sure that it has gone.

If the next core fails, the proxy orders retried ACKs alongside new ones from the same sender in that call. A hang-up waits for the ACK to be processed, subject to the existing half-second wait limit. A stalled retry can finish after the hang-up. It can no longer put an ended call back on the retry list. The other party can still send requests while this wait runs. This controls processing order on one server. Delivery order across a network can differ.

If a hang-up runs while its sender's earlier ACK is still queued, the worker can start the ACK itself. Only one worker handles that attempt. The hang-up keeps its original 500 ms budget from the start of processing. A slow next server can still exhaust it. Local senders briefly yield CPU when at least 48 ACKs are outstanding and more than one is waiting to start. Incoming network traffic has no such yield.

When a hang-up clears the retry list, a first ACK still being forwarded can finish its journey. Neither it nor its copies passed between local functions can put that ended dialog back on the list. Another phone that answered the same call retains its own retry protection. This decision travels only with the affected work. It leaves no permanent block on a call identifier.

A phone can hang up just as a carrier answers. The carrier may then repeat its answer until it gets the acknowledgement (ACK). Even after the call ends, the serving core can still send that ACK with the number and caller identity the carrier saw on the original INVITE. It uses the Contact and next route from the same answer. This does not open a new call or restore media.

The core retains the translation in memory for the shorter of `timers.linger` and 32 seconds. It disappears on restart and cannot be used with a replacement trunk configuration. It is local to the core that handled the original answer. It does not cover later changes negotiated by re-INVITE.

The optional `scscf.max_late_acks` setting limits the number of answers retained per serving core. The default is 50,000. At the limit the oldest entry expires first. A single entry can retain up to 4 KiB of text. The session counters for `scscf` and `dialog` report `late_ack` when a translation is used, `late_ack_evicted` on capacity pressure and `late_ack_oversize` when an entry is too large. Leave the key out for the default. If set explicitly, remove it before rolling back to a version that predates it.

A call that was still being set up does not survive its core once it rings:

| | What the parties notice |
|---|---|
| A core is stopped on purpose (`systemctl stop` or `restart`, an upgrade) | It ends such calls before it goes. What rings stops ringing, at a carrier too, and the caller is told that the call failed. A carrier that was calling in gets a 503 and can send the call again. The credit reserved for the call goes back. This takes up to 0.4 seconds, and up to a second more if the credit server does not answer. Answered calls go on. A call that did not ring yet is placed again through another core. |
| A core fails | The caller is told as soon as the others are sure that the core has gone. A call between phones stops ringing at the called phone. If the failed core had itself called a carrier, nobody can tell the carrier: the phone there rings on until the carrier gives up, and whoever answers hears nothing. The credit reserved for the call stays so until the credit server's own time limit. |

Emergency calls are not ended by a core that stops.

**Ending a desk phone's call to a carrier after a crash.** By default the replacement core can carry the audio on a floating address but lacks the phone's dialog. Hang-up or hold can return 481. The other party can hear silence until it hangs up. The core can close billing about twenty seconds after the loss while speech continues.

For a confirmed outbound call, the [optional carrier hang-up trial](CARRIER-HANGUP.md) lets either party hang up through the replacement core. It also keeps the original serving leg and charging session open during the call. It requires one shared floating address, a built-in carrier relay and a majority. Hold remains outside this trial.

The separate `cluster.recover_account_dialogs` option covers [calls between two accounts](ACCOUNT-RELEASE.md).

Some calls never get a hang-up: their phones went with the node, or the call ended while no core heard of it. Twenty seconds after a node has gone, the other cores go through its calls and ask every node whether it still has them. A call that nobody has is closed, with result 408, the reason "Lost with its node" and the time the node was last heard. A call that goes on gets a new owner. Nothing is closed while a node does not answer, so the previous behaviour stays until every node has been upgraded. In a cluster of two, the survivor waits ten minutes and only closes calls.

**Charging does not go on unless you ask for it.** Without the setting below, the credit server (Ro) and the accounting server (Rf) hear nothing more of a call whose core has failed, and its record still says that it was charged.

```yaml
cluster:
  recover_charging: true
```

| With `recover_charging` | |
|---|---|
| Sessions | The new owner goes on in the same credit and accounting sessions, under its own Diameter host name. Check that your servers accept that before you rely on it. |
| Used time | Each report counts once. One that the failed core had sent without seeing the answer is sent again with the same number and marked as a repeat (the Diameter T flag). |
| Numbers | Some may be left out. None is used twice for different content. |
| Credit limit | The new owner asks for more in time and cuts the call off when there is none. It does so from the moment it has the call. |
| Split networks | Only a core that hears a majority of three or more nodes reports use or cuts a call off by itself. In a cluster of two, a core that takes a call over only closes the sessions when a party hangs up. |

Set it on every core, once all of them run a version that has it. The default is off.

## 7. Counters worth watching

| Metric | Meaning |
|---|---|
| `ims_floating_conflicts_total` | Each time this node holds an address and first sees a competing claim, including when it gives way immediately. Check the `cluster.floating.conflict` event for the address. Confirm ownership and check cluster links before a restart. Both nodes can report the same incident. A network split can hide it until the link recovers. |
| `ims_transaction_ack_pending` | ACK handlers queued or running now in this process. Brief activity is normal. |
| `ims_transaction_ack_yields` | Times since startup that a local sender gave queued ACKs a chance to run. |
| `ims_transaction_ack_wait_expired` | Waits since startup that reached 500 ms with an ACK still outstanding. If rising, check CPU pressure and next-hop delay. Confirm individual outcomes in a call trace. An expiry alone does not establish a call failure or packet loss. |
| `ims_transaction_connection_resent` | Requests sent again on a new connection because the first one closed before an answer. A steady rise points to a peer that closes idle connections early. |
| `ims_transaction_connection_lost` | Requests given up about a second after their connection closed, as nothing came back another way. The call then takes the next route, the datagram or the diversion. |
| `ims_transaction_peer_gone` | Requests and ringing calls ended because the node they waited for had failed. It rises only when a node fails. |
| `ims_pcscf_standby_phones` | Phones of another node that this one could serve now (`cluster.recover_mobile_calls`). It should be close to the number of phones registered at the node that has the address, and is 0 there. Compare the two before you [restart another edge](#phones-on-a-floating-address). |
| `ims_pcscf_standby_call_legs` | Legs of the P-CSCF's calls that this node could carry on now. It should be close to the number of answered legs at the node that has the address, and is 0 there. |
