# Recovering a missing serving registration

This opt-in lab feature covers a narrow failure. A serving function has lost
a registration, its local access proxy still holds the authenticated phone
flow, and the HSS can return the original REGISTER details and a fresh service
profile. A trusted initial incoming INVITE can restore the binding and use
the registered subscriber's services without waiting for another REGISTER.

The edge proof exists only in memory. If the edge also restarts, recovery
needs a fresh authenticated registration. This matters especially for an
all-in-one process. A complete process restart loses both functions. A
checkpoint, peer replication and P-CSCF restoration through SAR-Flags each
follow their existing independent procedures.

## Lab configuration

Use a dedicated test subscriber and an HSS trusted to receive contact,
routing, identification and expiry data. Provision and protect the Cx
connection separately. Pin the HSS by its Diameter Origin-Host. The name
alone does not authenticate a peer. This mode sends backup and recovery
requests only to a direct peer with that identity. Loss of that connection
prevents these requests from using a same-realm relay. Verify the effect on
registration availability before enabling the feature in a lab. The
following fragment assumes a configured and connected lab HSS and a local
P-CSCF.

```yaml
scscf:
  serving_restoration: true
  hss_host: hss.ims.example
pcscf:
  subscribe_reg_event: false
cluster:
  enabled: false
```

Enable the option at startup before the test registration. It defaults to
false. Use a standalone node with ordinary Cx identities and a single
Digest-AKAv1-MD5 registration. Automatic P-CSCF event subscriptions, shared
profiles, multiple devices and restoration of previous subscription dialogs
are outside this mode. Do not turn off a required subscription in service.
Fresh authorised registration subscriptions can receive a new NOTIFY.
Temporary GRUUs and established calls are outside the recovered state.

## What the node checks

1. A successful authentication allows the S-CSCF to include the binding
   and absolute expiry in a registration or re-registration SAR. The local
   P-CSCF retains evidence only after the registration succeeds.
2. A terminating INVITE for a missing record can request the profile with
   UNREGISTERED_USER. The recovery answer must carry the pinned Origin-Host,
   IMS restoration feature bit 2, 3GPP experimental result 5007, one profile
   and one complete restoration group. Ordinary successful answers still
   provide unregistered services.
3. The private identity, presented public identities, Path, Contact, Call-ID,
   CSeq and lifetime must agree with the edge. An expired contact, closed
   stream or missing proof prevents restoration. The expiry comparison
   allows two seconds for SIP and Diameter rounding and uses the earlier
   deadline. An active UDP registration is evidence of the registered flow,
   without a new reachability probe.
4. Every alias must still be vacant. A local renewal or withdrawal takes
   precedence. A bounded withdrawal index may conservatively reject another
   identity sharing its slot. A new authenticated registration remains
   available in that case.
5. Each subsequent delivery checks the same live edge registration again.
   A new REGISTER through another serving function invalidates the old proof,
   even when the contact address stays the same.

Success emits `reg.serving_restored` and increments the S-CSCF registration
counter with result `restored`. An unavailable HSS or unusable backup cannot
supply a registered contact. Existing unavailable-call handling still applies.

## Evidence and limits

[The isolated test](../internal/app/serving_restore_test.go) uses a synthetic
Diameter peer, a simulated phone and a fresh S-CSCF registrar in the same
process. The serving function receives no registration checkpoint or replica.
The test checks one answered INVITE, a new registration notification and
refusals for stale, expired, withdrawn and mismatched data. The registrar
test exercises a concurrent renewal. This lab does not demonstrate a site
outage, automatic failover to another machine or vendor HSS interoperability.

```sh
go test -race -count=1 -run '^(TestServingRestoration.*|FuzzServingRestoration)$' ./internal/diameter ./internal/cx ./internal/registrar ./internal/app
```

The selected procedures are described in
[TS 23.380 sections 4.3.2 and 4.6.2](https://www.etsi.org/deliver/etsi_ts/123300_123399/123380/18.02.00_60/ts_123380v180200p.pdf)
and the Diameter fields in
[TS 29.229 sections 6.3 and 7.2](https://www.etsi.org/deliver/etsi_ts/129200_129299/129229/17.03.00_60/ts_129229v170300p.pdf).
