# Interoperability results

Tested on 21 December 2026 with two synthetic subscribers per run. Each row used its own isolated LTE core, HSS and policy control. The Open5GS and VectorCore exercises used their respective MMEs and gateways. The [radio simulator](../deploy/lab/epc/build.sh) provided the eNodeB and UEs. Each call was between subscribers of the same core.

## What worked

The first run for each configuration used the IMS default bearer for signalling and media. A second run enabled policy control for dedicated voice bearers. Follow the linked guide for the software revisions, prerequisites, configuration files and replay commands.

| EPC and HSS | Default bearer | Dedicated QCI 1 | Setup required |
| --- | --- | --- | --- |
| [Open5GS 2.8.0~noble5](OPEN5GS.md) | Passed | Passed | Standard PLMN domain with `-open5gs-280-imsi-only` and matching 15-digit IMSI identities |
| [Open5GS upstream ec7365c](OPEN5GS.md) | Passed | Passed | Standard PLMN domain, normal full private identity |
| [VectorCore](VECTORCORE.md) | Passed | Passed | Include phone number aliases. Use fixed subscriber IPv4 mappings for Rx. |
| [Hyperion HSS, MME and gateways](HYPERION.md) | Passed | Passed | Use `-rx-charging-id=false` with the tested PCRF and gateways for Rx. |

### Call and data path

1. Both UEs attached to the `ims` APN. The simulator checked QCI 5, the UE IPv4 address and the P-CSCF address returned in PCO.
2. One UE completed SIP registration with IMS AKA, subscribed to registration events, received a NOTIFY and deregistered. Both test UEs then registered for the call. The sequence yielded four successful AKA challenges including the authenticated deregistration.
3. The first UE dialled the second by telephone number. SIP and RTP traversed the EPC's GTP-U path. The probe checked the contents of ten PCMA packets in each direction. BYE returned 200. One SIP MESSAGE reached the recipient and returned 200.
4. Both UEs detached and released the S1 contexts. In the dedicated runs, the simulator also checked that QCI 1 was linked to the correct IMS bearer on each UE, carried ten packets up and ten down per UE, then released. Both Rx authorisations (AAR) and both session terminations (STR) returned Diameter 2001.

The Open5GS captures also showed bearer creation and deletion at the gateways. A separate Open5GS exercise placed internet on EBI 5/QCI 9, IMS on EBI 6/QCI 5 and voice on EBI 7/QCI 1. The supplied replay starts directly on the IMS APN.

### Compatibility limits

- **Open5GS 2.8.0** rejected the full private identity in a numeric PLMN domain. The opt-in Cx setting preserves the SIP domain and AKA exchange. A separate control with `ims.example.test` passed without this setting. Telephone-number LIR still returned experimental 2004 on 2.8.0. The single local S-CSCF delivered the call and message. The tested upstream HSS returned 2001.
- **VectorCore** returned Rx 5065 when the HSS lacked an address binding for dynamically allocated IPs. Fixed bindings passed. The offline guest used one vCPU. An intermittent empty PFCP response on a two-vCPU guest interrupted some attaches before IMS registration.
- **Hyperion gateways** rejected a dedicated rule with 5004 when the PCRF included the AF charging identifier. Omitting this optional identifier on Rx allowed the rule to install.

## Service and host checks

On a fresh Ubuntu 24.04 virtual machine the [installer](INSTALL.md) created a boot-enabled systemd service. Before and after reboot, the service was active, both Cx connections opened to Hyperion HSS, the console accepted the generated login and the probe completed a loopback call with two-way PCMA and SIP messaging. The configuration and credentials stayed unchanged across reboot.

For build, test and race checks, install Go, a C compiler and Node.js with the built-in test runner. Run these from the checkout on an idle Linux lab host.

```bash
go mod verify
make check
make race
```

For separate Linux IPsec checks, use a host with XFRM, ESP, iproute2, util-linux and permission to create unprivileged user, mount and network namespaces.

```bash
./deploy/lab/esp.sh
```

This exercise passed IPv4 and IPv6 kernel ESP transport and two authenticated SIP registration cycles over protected TCP with a simulated HSS. It checks packet counters for all four security associations. The LTE exercises above used unprotected SIP inside isolated labs.

## What remains unverified

These results cover short, local, single-S-CSCF calls. Physical handsets, radio scheduling, sustained audio quality, service under load, roaming, routing between independent cores, multi-site failover, carrier interconnect, SMS over IMS and emergency calling need separate acceptance tests. SIP MESSAGE delivery alone does not establish SMS service.

## Additional isolated trials

See [operating controls](OPERATIONS-TRIAL.md) and [the offline equipment evidence register](ORDINARY-LAB.md).
