# Contributing to Hyperion IMS

A single Hyperion process can serve many subscribers. Guard each call, connection and background task so a failure in one does not interrupt the others. Use these checks when preparing a change.

## Trust boundaries
- Decide who sent a message from where it came from, never from what it says.
  `node.E.FromCore(msg)` (internal/proxy/zone.go) is true only for messages
  built by this process, handed over in memory by a co-located function, or
  received from one of the network's own signalling nodes. Read the comment
  at the top of zone.go before touching routing or policy.
- Route/Path/Service-Route parameters (orig, term, ue, pleg, trunk),
  P-Served-User, P-Asserted-Identity, P-Profile-Key, integrity-protected and
  iscmark are claims, not proof. Believe them only when FromCore is true.
- FromCore says only that the previous hop was a core function. Every function
  that takes requests from outside the core (P-CSCF from phones, I-CSCF and
  S-CSCF from trunks and other networks, SIP accounts) must remove the markers
  and headers above, or refuse the request, before handing it on.
- The P-CSCF decides integrity-protected itself, from the IPsec security
  association or authenticated TLS flow the message really arrived on, and
  always overwrites what the phone sent.
- `sip_guard.trusted` lists only the network's own edge and core nodes. Never
  carriers, PBXs or customer networks: anything listed there is core.
- In-dialog requests and NOTIFYs must match stored dialog or subscription
  state. Otherwise answer 481.
- Inbound Diameter peers must match a configured peer by source address and
  Origin-Host. Refuse unknown peers.
- Latch media only to the negotiated SDP address or the signalling peer's IP
  address. Never send media or relay traffic to loopback, link-local,
  multicast, unspecified or this node's own addresses.

## Untrusted input
- Every value from SIP, SDP, RTP, Diameter, SMS PDUs, STUN/TURN, DTLS, HTTP or
  files is hostile. Check bounds before indexing, check ranges before using a
  value as a table index, divisor or allocation size, and validate it before
  passing it to C. A crash in C cannot be recovered.
- Every parser or framer ships with a Go fuzz test (testing.F) in the same
  change, seeded with real captures and known-bad inputs.
- Every buffer, map, queue, connection set, subscription set and metric label
  set has a cap that comes from config, an eviction rule, and a metric for
  when the cap is hit. Metric labels never carry raw network input.

## Failure containment
- Every goroutine that handles network input, and every timer or callback,
  starts with `defer safe.Recover(log, "where")` (or uses `safe.Go`,
  `safe.Run`, `safe.Handle` from internal/safe), so a panic is logged with its
  stack, counted in `ims_panics_recovered_total`, and ends only that message,
  call, connection or stream. Never leave a lock held after a recovered panic.
- No dials, TLS handshakes or blocking writes on receive loops, on timer-wheel
  callbacks, or while holding a lock. Use per-destination send queues with
  deadlines.
- Every network operation has a deadline. SCTP sockets need SO_SNDTIMEO and
  SO_RCVTIMEO because the library doesn't support deadlines.

## Secrets and fraud
- Never return secrets (passwords, keys, CK/IK, digest responses) from any
  API, and never write them to traces or logs.
- Every path that creates a chargeable or off-net leg (forwarding,
  deflection, scripts, webhooks, SIP accounts, trunks) runs the same barring,
  number classification and credit checks as a normal originating call.
- Emergency calls bypass barring, forwarding and credit checks, but never
  identity policing.

## Configuration and deployment
- Existing configuration files must keep loading and working. Prefer secure
  defaults; where one could break a working deployment, add an explicit
  opt-out setting that logs a warning while the insecure behaviour is in use.
- Phones must reach only the P-CSCF and media ports. The I-CSCF, S-CSCF, TAS,
  console, API, Diameter and cluster ports belong on addresses phones and the
  internet cannot reach, or behind the firewall.
- For a live deployment, confirm operator approval, test the build and
  rehearse a return to the previous version.

## Tests and CI
- A security fix lands with a regression test that fails before the fix.
- New tests listen on port 0 or a unique loopback address, never on a fixed
  port.
- Keep `make check` and `make race` green. Run govulncheck and staticcheck
  before proposing a change.
- Don't commit generated binaries (such as eBPF objects) unless CI rebuilds
  them and checks they match.
