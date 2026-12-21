# Hyperion IMS with VectorCore LTE

Use VectorCore for the EPC and Hyperion for the P-CSCF, I-CSCF, S-CSCF and media relay. The VectorCore HSS supplies both S6a for the MME and Cx for IMS. You only need one HSS.

This guide starts with a working VectorCore packet core. For an isolated test with all six VectorCore processes and two simulated phones, see [Run the complete lab](#run-the-complete-lab).

## 1. Give phones a route to IMS

The examples use PLMN 001/01 with IMS domain `ims.mnc001.mcc001.3gppnetwork.org`. The lab puts the HSS and IMS on one machine. Substitute your own PLMN, addresses and number range together.

* In the MME, set `nas.eps_network_feature_support.ims_voice_over_ps: true` for the lab. Check that the MME reaches the HSS over S6a and the SGW-C over S11.
* Add `ims` to the subscriber's allowed APNs in the HSS. Use IPv4, QCI 5 for signalling. The lab uses a single default APN named `ims`. On an existing network, retain the existing data APN and add a separate IMS PDN.
* Configure the SMF as the PGW-C. Add an entry under `apns` in `smf.yaml` and map the same network instance to the UPF's SGi interface. The example assumes that `198.18.0.1` is the P-CSCF on the IMS host and `198.18.0.2` is the UPF on that link.

```yaml
apns:
  - name: ims
    network_instance: ims
    ipv4_pool: 10.45.0.0/24
    mtu: 1400
    pcscf: ["198.18.0.1"]
```

The UPF must forward between S5-U and SGi. Check for its XDP attachment and both PFCP associations. Route the UE pool back through the UPF. The test guest uses `ip route add 10.45.0.0/24 via 198.18.0.2 dev ims0 mtu 1400`. Reserve headroom for GTP-U on the transport links. In the lab a large SIP NOTIFY required multiple IP fragments. A successful REGISTER alone can miss that problem.

## 2. Provision the subscriber in VectorCore

Use the existing HSS subscriber and authentication record for the test SIM. Add an IMS subscriber with the same IMSI and a digits-only international MSISDN. Associate an iFC profile with the IMS subscriber. VectorCore inserts the profile content into its Cx ServiceProfile. This is the XML fragment used in the test.

```xml
<PublicIdentity><Identity>sip:{imsi}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>
<PublicIdentity><Identity>tel:+{msisdn}</Identity></PublicIdentity>
<PublicIdentity><Identity>sip:+{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>
```

Keep the braces in the template. Confirm that the HSS assigns `sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060` in `hss.scscf_pool`. The lab [HSS configuration](../deploy/lab/epc/vectorcore/hss.yaml) uses Diameter identity `hss.epc.mnc001.mcc001.3gppnetwork.org` and realm `epc.mnc001.mcc001.3gppnetwork.org`. If your host differs, match the peer host in the IMS YAML to the HSS Origin-Host. Keep management endpoints private and authenticated outside the isolated guest.

## 3. Configure Hyperion IMS

Build and copy the binary as described in [the installation guide](INSTALL.md#2-build-and-copy-the-binaries). Run these commands on a fresh IMS host. The machine must already own the P-CSCF address.

```bash
sudo /usr/local/bin/hyperion-ims setup -yes \
  -mcc 001 -mnc 01 -country-code 44 \
  -ue-address 198.18.0.1 -core-address 127.0.0.1 \
  -hss 127.0.0.1:3868 -hss-realm epc.mnc001.mcc001.3gppnetwork.org \
  -pcrf no -ipsec no -services no -media-ports 30000-30999 \
  -on-net 447700900 -reg-event
sudo /usr/local/bin/hyperion-ims -check
sudo /usr/local/bin/hyperion-ims install
systemctl is-enabled hyperion-ims
systemctl is-active hyperion-ims
curl -fsS http://127.0.0.1:19080/readyz
```

The lab uses SIP on port 5060, UDP media ports 30000–30999, Diameter over TCP 3868 and a loopback console. Keep this unprotected SIP example isolated. For a physical device, match its IPsec requirements and provision the handset's IMS profile. Agree the IMS number prefix with the assigned numbers. The P-CSCF address in the SMF must equal the address advertised to the phones.

## 4. Check registration and a call

1. Check the UE received the IMS APN, QCI 5 and P-CSCF in PCO. For this MME revision the simulator requests the APN and PCO in the initial PDN Connectivity Request. Waiting for a separate ESM Information Request on initial attach stalled the test.
2. Expect a SIP 401 challenge followed by a successful authenticated REGISTER. Confirm that P-Associated-URI includes both the IMSI-derived address and the telephone number. If only the IMSI appears and dialling the number returns 480, check the iFC profile link and re-register.
3. Call the second registered test number. Verify media in each direction, hang up, then confirm the relay and call counters return to zero.

```bash
curl -fsS http://127.0.0.1:19080/metrics |
  grep -E '^ims_(auth_total|diameter_requests_total|media_rtp_packets|media_relay_sessions|calls\{)'
```

## Run the complete lab

Use an **unprivileged account** on Ubuntu 24.04 x86-64 with read/write access to `/dev/kvm`, Go 1.27, Python 3.12, matching installed kernel modules for SCTP, veth and TUN, and an up-to-date APT package index. A matching kernel image must be readable under `/boot` or downloadable by APT. From the Hyperion IMS repository root, install missing prerequisites and run the script.

```bash
sudo apt-get install build-essential git python3-yaml qemu-system-x86 busybox-static \
  cpio zstd kmod iproute2 ethtool curl
bash deploy/lab/epc/vectorcore/run.sh
```

The [runner](../deploy/lab/epc/vectorcore/run.sh) fetches pinned source revisions, builds the binaries and boots an offline KVM guest with 1.5 GiB RAM. It obtains no host network interface. The guest uses SQLite and two synthetic SIMs with public 3GPP test vectors. Never provision those keys on a live network. The [configuration generator](../deploy/lab/epc/vectorcore/configure.py), [subscriber fixture](../deploy/lab/epc/vectorcore/provision.py) and [guest procedure](../deploy/lab/epc/vectorcore/guest.sh) record the settings. The guest runs the IMS in the foreground with the same settings without installing the systemd service. It powers off at the end.

| Component | Tested source revision |
| --- | --- |
| VectorCore HSS | [38b4ef8](https://github.com/vectorcore-mobile/vectorcore-hss/tree/38b4ef8be7d91ad59502e7052e85eafaeb3fcb0a) |
| VectorCore MME | [bf7293a](https://github.com/vectorcore-mobile/vectorcore-mme/tree/bf7293ae7427e6f346fd3145697c58a07d7e8b9a) |
| VectorCore SGW-C and SGW-U | [9f5912b](https://github.com/vectorcore-mobile/vectorcore-sgw/tree/9f5912b9dcfab98dfb5d563cff8c67a894bbcc8f) |
| VectorCore SMF and UPF as PGW-C and PGW-U | [66d215d](https://github.com/vectorcore-mobile/vectorcore-UPF/tree/66d215d9c1d37a6da6524c522b1160bb0ddf8324) |
| Simulated eNodeB and UEs only | [Hyperion simulator 6b1106b](https://github.com/lodestarnetworks/hyperion-mme/tree/6b1106ba30a329c96de5f2f23e09070f99e5b997) |

Both simulated UEs attached at QCI 5 and received `198.18.0.1` via PCO. SIP traversed S1-U and S5-U. The checks covered IMS AKA, registration events, deregistration, a call, ten PCMA payloads verified each way, BYE, SIP MESSAGE delivery and both LTE detaches. By default, the call uses the IMS default bearer.

### Test dedicated voice bearers

Run a separate guest with Rx and Gx enabled.

```bash
bash deploy/lab/epc/vectorcore/run.sh --rx
```

This version uses `-pcrf yes` in the IMS setup command. The SMF enables Gx, sets its destination realm to `epc.mnc001.mcc001.3gppnetwork.org` and connects to the same HSS over TCP 3868. The lab assigns fixed subscriber routes in the HSS for the two test IMSIs, matching the addresses allocated on the IMS APN.

| Test IMSI | IMS IPv4 | Phone number |
| --- | --- | --- |
| 001010000000001 | 10.45.0.2 | +447700900001 |
| 001010000000003 | 10.45.0.3 | +447700900003 |

Expect two successful Rx AARs, two QCI 1 bearers (EBI 6 linked to EBI 5) and ten RTP packets in each direction on each dedicated tunnel. Hangup triggers two successful Rx STRs. The simulator acknowledges NAS deactivation first, then the matching E-RAB release. The guest checks the SMF created and removed both bearers, and the IMS has no active call or media relay left.

### Limits observed

* With dynamic addresses alone, both Rx requests returned experimental code 5065. The PCRF could not match the media request to an IP-CAN session. At the tested revisions the [SMF](https://github.com/vectorcore-mobile/vectorcore-UPF/blob/66d215d9c1d37a6da6524c522b1160bb0ddf8324/internal/smf/gx/client.go#L288-L290) sends the IPv4 address on Gx with a two-byte address family. The [HSS](https://github.com/vectorcore-mobile/vectorcore-hss/blob/38b4ef8be7d91ad59502e7052e85eafaeb3fcb0a/internal/diameter/gx/ccr.go#L37-L39) expects four bytes in total. It therefore has no dynamic IPv4 binding for the [Rx lookup](https://github.com/vectorcore-mobile/vectorcore-hss/blob/38b4ef8be7d91ad59502e7052e85eafaeb3fcb0a/internal/diameter/rx/session_binding.go#L42-L59). The fixed addresses above were necessary for this test. Check the actual address, IMSI and APN bound to each Gx session before enabling Rx on other deployments.
* The one-vCPU guest uses a single Go scheduler thread per process. In a two-vCPU test, VectorCore SGW-C intermittently reported an empty PFCP Session Establishment Response during attach. Check the SGW-C and SGW-U logs if attach fails before IMS registration.
* Upstream labels its SMF/UPF as alpha. This exercise does not cover IPsec, SMS over IMS, emergency calls, physical handsets, carrier interconnect or capacity under load.
