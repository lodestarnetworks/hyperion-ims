# IPv6 standby gateway rehearsal

A standby can claim the service address and still spend roughly a second waiting for a lost IPv6 neighbour solicitation to be retried. The kernel can then release many old packets together. Counting arrivals alone can hide the interruption.

## What to measure

In a disposable lab, build the application test binary on Linux. Run it from `internal/app` inside a new user and network namespace with just loopback up, exactly as in the protected site-loss tests. The optional path exercise also needs Python 3.10+, iproute2, nft and iputils ping.

```sh
go test -race -c -o /tmp/app.test ./internal/app
cd internal/app
HYPERION_LOSS_NETNS=1 HYPERION_LOSS_GATEWAY=1 \
  unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    exec /tmp/app.test -test.v -test.count=1 -test.run "^TestSiteLossEdgeGateway$|^TestLossTalk"
  '
```

Both cases use the same protected call. The bridge stack owns the simulated router address and the synthetic phone. The standby has its own IPv6 address and a host route via the router. No other device forwards the packets. The test discards the first matching neighbour solicitation in the disposable standby namespace after preparation. It requires exactly one discard in the cold case and none in the prepared case. It checks that the dynamic router entry is reachable after takeover in both cases. The usual call, registration, policy, port, payload, timing and release checks still apply. The namespace and test rule disappear at the end.

`AUDIO` reports arrived and missing packets and the maximum gap between arrivals. `SPEECH` measures from the marked loss or the start of a control window using a single monotonic clock. It separates write failures, undelivered packets and successfully delivered packets more than 60 ms old. The latter include time waiting for the receiving application. New speech must reach both phones within the existing timeout. The test needs the original number of on-time packets and at least five consecutive on-time packets at the tail, or the whole window if shorter. After a fault action or planned drain returns, the final five must have been sent after that action. A packet in flight for up to 60 ms may follow the tail. The longest interval between fresh packets, including the time from the cut and up to the stop request, must also fit the existing gap budget. The socket drain after stopping does not extend that window. This threshold is a test convention. Real playout buffers, codecs and concealment vary.

## Standalone check

`standby_gateway.py` is an optional one-shot Linux check. No daemon calls it. Its default reads kernel state only. It requires three distinct, native unicast IPv6 addresses with global scope, one up Ethernet interface, a direct route to the specified gateway and a route through that gateway to a reference address. It checks only the path from the selected stable source. Supply an operator-owned test reference with the same routing policy as the access leg. Nothing is sent to the reference.

The following addresses belong to the isolated exercise. Use this example only inside its simulated standby.

```sh
python3 -IB ../../deploy/lab/standby_gateway.py --interface edge-b \
  --source 2001:db8:94::2 --gateway 2001:db8:94::1 --reference 2001:db8:92::41
```

Passing `--warm` sends one numeric ICMPv6 echo with hop limit one to the explicitly named router, then repeats the route checks. Use only with a stable, dedicated source and a router you operate and have approval to contact. Never use a floating service address, a subscriber, a carrier peer or an arbitrary destination as the warm target. The tool cannot determine ownership. An echo can be filtered, and the kernel can mark a cached entry stale. Success is a momentary observation of a dynamic reachable entry. Exit 1 means unconfirmed, including missing dependencies and unsupported kernel output. Check the actual policy route from the service address separately once the node holds it.

This check does not cover tunnels, policy rules for other source addresses, link-local routers, ECMP, return traffic, provider acceptance or readiness to serve users. Do not use its result as an election, fencing or promotion decision. It changes no address, route, timer, service, firewall rule or static neighbour. To stop, omit the one-shot invocation. Any learned dynamic entry expires normally. Leave the existing neighbour table intact.
