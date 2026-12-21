# Hyperion IMS with an Open5GS LTE core

Open5GS provides the MME, HSS, SGW-C/U, SMF/PGW-C, UPF/PGW-U and PCRF. Hyperion runs the P-CSCF, I-CSCF, S-CSCF and media relay. The I-CSCF and S-CSCF connect directly to the Open5GS HSS over Diameter Cx. This configuration uses one S-CSCF.

**Keep the standard IMS domain** for PLMN 001/01, `ims.mnc001.mcc001.3gppnetwork.org`. Select the Cx settings that match your HSS.

| Open5GS HSS | Hyperion IMS setup |
| --- | --- |
| [Tested upstream revision](https://github.com/open5gs/open5gs/tree/ec7365c4c40fb672a0a51d89f53e1593baa68d45) | Use the standard command below. |
| Ubuntu package `2.8.0~noble5` | Add `-open5gs-280-imsi-only` to the setup command. Keep the same domain in SIP and both Cx peer names. |

The [2.8.0 Cx parser](https://github.com/open5gs/open5gs/blob/v2.8.0/src/hss/hss-cx-path.c) counts digits after the @ sign when reading an IMSI. This caused `Invalid User-Name BCD` and SIP 480 in the standard-domain test without the option. The [tested upstream parser](https://github.com/open5gs/open5gs/blob/ec7365c4c40fb672a0a51d89f53e1593baa68d45/src/hss/hss-cx-path.c) stops at @.

The compatibility option is off by default. For an existing configuration, set `open5gs_280_imsi_only: true` in the `diameter` block on both the I-CSCF and S-CSCF. It applies to all Cx peers on that node. Use it only with the affected HSS and subscribers that register as `IMSI@home-domain` with the matching `sip:IMSI@home-domain` public identity. The IMSI must contain exactly 15 digits. Alias registrations and other realms are rejected in this mode. The HSS can still assign telephone numbers through its subscriber profile.

Hyperion sends the IMSI alone in Cx User-Name for UAR, MAR and SAR when the private identity is present. It checks the returned identities before restoring the full private identity in the registrar and subscriber profile. SIP, the public identity, the IMS domain and AKA verification stay unchanged. After moving to a fixed HSS, disable this option in an idle maintenance window and re-register the test UEs.

## Connect an existing lab EPC

Start with a working [Open5GS EPC](https://open5gs.org/open5gs/docs/guide/01-quickstart/) and the [IMS build prerequisites](INSTALL.md#1-prepare-linux). These examples assume Open5GS and IMS share a Linux host. Replace the sample identity, addresses, subscriber numbers and prefix with your own lab settings. The loopback Cx peers use TCP without TLS. Keep Diameter and the console private.

1. **Provision the test subscribers.** In the Open5GS subscriber editor, keep any existing internet session. Add an IPv4 `ims` APN with QCI 5 and assign each subscriber a distinct MSISDN, digits only. Use the same IMSI, K, OPc and AMF on the test SIM and in the HSS. The [synthetic subscriber](../deploy/lab/epc/open5gs-subscriber.json) uses public test values for the isolated replay only.

2. **Advertise the P-CSCF.** Use an address assigned to the IMS host and reachable from the IMS UE pool. Add `p-cscf` inside the existing `smf` block of `smf.yaml`. If using a separate IMS pool, append the matching session to both `smf.session` and `upf.session`. The UPF needs a TUN device with the gateway address and IMS needs a return route to the UE subnet. The example uses a second pool alongside the internet APN.

   ```yaml
   # smf.yaml, merge with existing entries
   smf:
     p-cscf: [198.18.0.1]
     session:
       - {subnet: 10.46.0.0/16, gateway: 10.46.0.1, dnn: ims}
   ```

   ```yaml
   # upf.yaml, merge with existing entries
   upf:
     session:
       - {subnet: 10.46.0.0/16, gateway: 10.46.0.1, dnn: ims, dev: ogstun2}
   ```

   On a fresh lab host, these commands create the extra TUN and local P-CSCF address until reboot. Skip resources that already exist. Use the host's network configuration to persist them.

   ```sh
   sudo ip tuntap add ogstun2 mode tun
   sudo ip addr add 10.46.0.1/16 dev ogstun2
   sudo ip link set ogstun2 up
   sudo ip addr add 198.18.0.1/32 dev lo
   ```

3. **Allow both Cx clients.** Keep the MME peer in the HSS freeDiameter configuration, usually `/etc/freeDiameter/hss.conf`. Append both identities. The examples assume the HSS uses `hss.localdomain`, realm `localdomain`, at `127.0.0.8:3868`. For a different PLMN, substitute its IMS domain in both peer names and the IMS setup command.

   ```text
   ConnectPeer = "icscf.ims.mnc001.mcc001.3gppnetwork.org" { ConnectTo = "127.0.0.1"; No_SCTP; No_TLS; };
   ConnectPeer = "scscf.ims.mnc001.mcc001.3gppnetwork.org" { ConnectTo = "127.0.0.1"; No_SCTP; No_TLS; };
   ```

   Apply the HSS, UPF and SMF changes in an idle lab. On a package-based system use `sudo systemctl restart open5gs-hssd open5gs-upfd open5gs-smfd`. Check that the MME reconnects to the HSS and that the SMF and UPF establish PFCP before attaching any UEs.

4. **Install Hyperion as a service.** From the repository root, on a fresh installation, build and install the executable outside your home directory. The following settings match the synthetic UDP clients. For IPsec-capable handsets, select `-ipsec yes` and configure ESP and protected SIP ports for your test network. Keep `-pcrf no` for this initial test because the Open5GS PCRF is a separate peer. **For the 2.8.0 package**, change `setup -yes` to `setup -yes -open5gs-280-imsi-only` on the third command.

   ```sh
   make build
   sudo install -m 0755 bin/hyperion-ims /usr/local/bin/hyperion-ims
   sudo /usr/local/bin/hyperion-ims setup -yes \
     -mcc 001 -mnc 01 -country-code 44 -domain ims.mnc001.mcc001.3gppnetwork.org \
     -ue-address 198.18.0.1 -core-address 127.0.0.1 \
     -hss 127.0.0.8:3868 -hss-realm localdomain \
     -pcrf no -ipsec no -services no -reg-event -on-net 4477009
   sudo /usr/local/bin/hyperion-ims -check
   sudo /usr/local/bin/hyperion-ims install
   systemctl is-enabled hyperion-ims
   systemctl is-active hyperion-ims
   curl -fsS http://127.0.0.1:19080/readyz
   ```

   Save the generated console password privately. The service starts at boot. For the sample number range, `-on-net 4477009` keeps calls to those numbers local.

5. **Verify the path.** Look for both Cx peer connections in the HSS log. Reattach the test UEs so they request the P-CSCF in protocol configuration options (PCO). Confirm that each receives the expected IMS address and P-CSCF. Check SIP REGISTER for a 401 challenge followed by 200 OK. Call between two registered users and verify two-way media and hang-up. If registration succeeds but audio fails, check the UE return route, the advertised SDP address and UDP ports 30000–39999. The console readiness check alone cannot establish that a call works.

## Replay the two-UE test without touching an installed EPC

Run this separate foreground exercise as an ordinary user. The test uses Linux user, network, mount and PID namespaces, SCTP and `/dev/net/tun`. It starts a private MongoDB and Open5GS EPC, including NRF for the SMF. Only the eNodeB and simulated UEs come from the Hyperion MME source. All packet-core processes are Open5GS.

The tested environment was Ubuntu 24.04 x86-64, Python 3.12 with PyYAML and PyMongo, MongoDB 8 (`mongod` on PATH), Go 1.26 or newer, Git, iproute2, util-linux and the [Open5GS build dependencies](https://github.com/open5gs/open5gs/blob/ec7365c4c40fb672a0a51d89f53e1593baa68d45/.github/workflows/meson-ci.yml). Start in the Hyperion IMS repository root. A source build takes several minutes.

```sh
set -eu
ims_root=$PWD
lab=$(mktemp -d)
mkdir "$lab/bin"
go build -mod=readonly -trimpath -o "$lab/bin/" ./cmd/hyperion-ims ./cmd/hyperion-ims-probe
git clone https://github.com/lodestarnetworks/hyperion-mme.git "$lab/mme"
git -C "$lab/mme" checkout --detach 6b1106ba30a329c96de5f2f23e09070f99e5b997
./deploy/lab/epc/build.sh "$lab/mme" "$lab/bin"

git clone https://github.com/open5gs/open5gs.git "$lab/open5gs"
git -C "$lab/open5gs" checkout --detach ec7365c4c40fb672a0a51d89f53e1593baa68d45
cd "$lab/open5gs"
meson setup build --prefix="$lab/installed" --buildtype=release
ninja -C build -j3 install

cd "$lab"
python3 "$ims_root/deploy/lab/epc/open5gs.py" --open5gs "$lab/installed" \
  --bin "$lab/bin" --domain ims.mnc001.mcc001.3gppnetwork.org
```

To test the older Ubuntu 24.04 packages instead, use a clean extraction of the Open5GS `common`, `mme`, `hss`, `sgwc`, `sgwu`, `smf`, `upf`, `nrf` and `pcrf` packages under one directory. The runtime shared libraries must be present on the host. Use fresh sample configurations for either route. Point `--open5gs` at the extraction directory, here `$lab/packages`.

```sh
python3 "$ims_root/deploy/lab/epc/open5gs.py" --open5gs "$lab/packages" \
  --bin "$lab/bin" --domain ims.mnc001.mcc001.3gppnetwork.org --open5gs-280-imsi-only
```

The setup command uses a single leading hyphen. The Python replay uses two. A separate control test with a programmable client and the digit-free domain `ims.example.test` also worked on 2.8.0 with the option off.

**What passes.** The replay attaches two UEs directly to the `ims` APN on 10.45.0.0/16, validates QCI 5 and the P-CSCF in PCO, exercises IMS AKA and registration events, deregisters and re-registers, connects a call over GTP-U, verifies ten PCMA RTP packets per direction, receives BYE 200 and delivers one SIP MESSAGE. Both UEs detach. Expect the final line to start with `PASS: Open5GS LTE attach`. A separate test with internet on EBI 5/QCI 9, IMS on EBI 6/QCI 5 and dedicated voice on EBI 7/QCI 1 also passed on both builds.

The runner prints its private log directory. Inspect `radio.log`, `metrics.txt`, `hss.log` and `ims.log`. With `--trace` and `dumpcap` installed it also captures lab traffic. Keep these test files private. The lab stops its processes automatically. On 2.8.0 the HSS returned experimental 2004 for the telephone-number location lookup. The single local S-CSCF delivered the call and message. The upstream revision returned 2001.

## Optional voice bearer with Rx

The default replay carries media on the IMS default bearer. Add `--rx` to the same command for a second, independent run. This example uses the upstream build.

```sh
python3 "$ims_root/deploy/lab/epc/open5gs.py" --open5gs "$lab/installed" \
  --bin "$lab/bin" --domain ims.mnc001.mcc001.3gppnetwork.org --rx
```

For an existing lab, add the P-CSCF peer to the PCRF freeDiameter configuration and keep the SMF peer. Substitute the actual IMS domain.

```text
ConnectPeer = "pcscf.ims.mnc001.mcc001.3gppnetwork.org" { ConnectTo = "127.0.0.1"; No_SCTP; No_TLS; };
```

In the Hyperion configuration, keep the Cx peer and append a second entry to `diameter.peers`. Merge the Rx settings into `pcscf.rx`.

```yaml
diameter:
  peers:
    - host: pcrf.localdomain
      realm: localdomain
      address: 127.0.0.9:3868
      transport: tcp
      applications: [Rx]
pcscf:
  rx:
    enabled: true
    pcrf_realm: localdomain
    pcrf_host: pcrf.localdomain
    signalling_aar: false
    charging_id: true
```

Under each subscriber's `ims` session, add a PCC rule for QCI 1. The replay uses ARP priority 2, pre-emption capability and vulnerability both set to 1, and 96 kbit/s in each direction for both GBR and MBR. Leave the flow list empty so the PCRF can populate the filters during the call. Check the generated `ims.yaml` and the [runner](../deploy/lab/epc/open5gs.py) for exact field names. Apply the PCRF and IMS changes in an idle lab and reattach the test subscribers.

Both tested Open5GS builds accepted two Rx AARs and two STRs with result 2001. The simulated eNodeB checked that each UE received a dedicated QCI 1 bearer linked to its IMS bearer. It held the first media packet until both dedicated tunnels were available, then verified ten uplink and ten downlink packets per UE on the dedicated tunnels and checked both releases. This checks bearer assignment and packet delivery. Radio scheduling, congestion behaviour, physical handsets, IPsec, external calling, emergency calling and multi-S-CSCF routing require separate tests.
