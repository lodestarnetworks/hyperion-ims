# Connect Hyperion IMS to the Hyperion LTE core

For a persistent installation, start with the [IMS service instructions](INSTALL.md) and the [HSS service guide](https://github.com/lodestarnetworks/hyperion-hss/blob/main/docs/CONFIGURATION.md). The HSS authenticates the SIM for both LTE and IMS. The MME and gateways give the phone a route to the P-CSCF. The IMS then handles registration, calls and messages.

## Connect existing services

1. **HSS.** Enable IMS for the member and subscriber. Assign the subscriber an `ims` APN with QCI 5, an IMS service profile, a private identity (`IMSI@home-domain`) and public identities for the IMSI, SIP number and `tel:` number. Put them in the same implicit registration set. Allow `Digest-AKAv1-MD5` for the lab. Keep SIM secrets in the HSS and the SIM.
2. **Diameter.** Keep the MME's S6a peer and add the I-CSCF and S-CSCF as Cx peers in the HSS. Use the IMS Origin-Host names, scoped to the member. The [lab HSS config](../deploy/lab/hss.yaml) shows the two entries. The HSS installer starts with `hss.localdomain` in realm `localdomain`. If that is your HSS, give IMS `-hss-realm localdomain`. The IMS home domain can differ. Match the member's IMS domain and visited network ID to avoid a roaming rejection.
3. **[MME](https://github.com/lodestarnetworks/hyperion-mme/blob/main/docs/CONFIGURATION.md).** Set the operator's MCC, MNC and TAC. Route the `ims` APN to the PGW and set `ims_voice_over_ps` when voice service is available. Use the same HSS and subscriber as IMS.
4. **[Gateways](https://github.com/lodestarnetworks/hyperion-sgw-pgw/blob/main/docs/CONFIGURATION.md).** Configure the IMS APN and UE pool on both PGW roles. Set the PGW-C profile's `pcscf_ipv4` to the P-CSCF's reachable IP. The PGW returns this address in protocol configuration options (PCO). Route the UE pool back through the PGW. Allow SIP and the media relay's UDP port range between the UE pool and IMS.
5. **IMS.** Use the same P-CSCF address as `-ue-address`. Set `-on-net` to your local number prefixes, in international digits without `+`. Enable `-reg-event` for registration notifications. Verify the generated Diameter peer host, realm and port against the HSS. Keep management listeners private.

For the test PLMN `999/70`, the home domain is `ims.mnc070.mcc999.3gppnetwork.org`. The following example assumes that IMS has a reachable address of `10.77.0.60` on the IMS network and shares a host with the HSS. Replace the addresses, operator codes and number prefixes for your test network. Use a fresh system after installing the binary. The wizard prints a generated admin password, so keep the terminal private.

```bash
sudo /usr/local/bin/hyperion-ims setup -yes \
  -mcc 999 -mnc 70 -country-code 44 -ue-address 10.77.0.60 \
  -core-address 127.0.0.1 -hss 127.0.0.8:3868 -hss-realm localdomain \
  -on-net 4477009 -reg-event -media-ports 30000-30999 \
  -ipsec yes -pcrf no -services no
sudo /usr/local/bin/hyperion-ims -check
sudo /usr/local/bin/hyperion-ims install
```

This starts a boot-enabled IMS with handset IPsec enabled. Verify the device's carrier profile, access security and policy support with your own equipment. For a first trial without equipment, skip the service commands and run the automatic lab below. Its two simulated phones use unencrypted SIP inside an isolated network.

## Run the temporary lab

Use Linux with a C compiler, Go 1.27+, Python 3.12+, PyYAML, Git, iproute2 and util-linux. The full LTE test also needs SCTP and `/dev/net/tun`. Run as a normal user with permission to create user and network namespaces. A disposable VM works well. The script builds the software, uses a private network and a new database, then stops the processes and removes the temporary files.

From the directory containing your `hyperion-ims` checkout, clone the other projects alongside it. The following commands select the tested revisions in fresh clones.

```bash
git clone https://github.com/lodestarnetworks/hyperion-hss.git
git -C hyperion-hss checkout --detach fd07e2b78a962d651a9e14acbc72be06bb1ef45c
cd hyperion-ims
./deploy/lab/smoke.sh
```

This first test uses the actual HSS and IMS with two simulated phones on loopback. To send SIP and RTP through LTE bearers, continue from the IMS directory.

```bash
git clone https://github.com/lodestarnetworks/hyperion-mme.git ../hyperion-mme
git -C ../hyperion-mme checkout --detach 6b1106ba30a329c96de5f2f23e09070f99e5b997
git clone https://github.com/lodestarnetworks/hyperion-sgw-pgw.git ../hyperion-sgw-pgw
git -C ../hyperion-sgw-pgw checkout --detach 27d2bd98d9cecb758ec20a292fc32ceb2e814898
./deploy/lab/smoke.sh --epc
```

The full test starts the Hyperion MME, HSS, SGW-C/U, PGW-C/U and IMS. The [test runner](../deploy/lab/smoke.py) gives each simulated phone an IPv4 bearer on `ims`. Both must receive QCI 5 and P-CSCF `10.77.0.60` in PCO. A separate network namespace carries phone traffic over the assigned GTP-U tunnels. The HSS demo supplies synthetic IMSIs `999700000000001` and `999700000000003` with public test credentials. Keep these out of serving networks.

### Add dedicated voice bearers

The previous `--epc` run uses one default IMS bearer per phone for signalling and media. To test policy control, run a separate exercise from the same directory.

```bash
./deploy/lab/smoke.sh --qci1
```

This enables the PCRF in Hyperion HSS, connects the P-CSCF over Rx and connects PGW-C over Gx. Each phone must receive a QCI 1 voice bearer linked to its QCI 5 IMS bearer. The runner checks distinct tunnel IDs, ten packets up and ten down on each dedicated tunnel, then bearer release and two successful Rx termination answers.

For this combination of HSS and gateways, enable `pcrf.enabled` on the HSS, authorise the two additional Diameter peers, set `gx_dedicated_rules: true` on the PGW-C IMS profile and supply a durable PGW-C `state_file`. Configure the PGW-C Gx peer with the HSS host, realm and address. On IMS use `-pcrf yes -rx-charging-id=false` at setup. For an existing configuration, set `pcscf.rx.charging_id: false` in the YAML before starting the service. The tested PCRF otherwise forwards the AF charging identifier to the gateway, which rejects the rule with Diameter result 5004. This setting omits the charging correlation identifier on Rx. The [runner](../deploy/lab/smoke.py) shows the exact test settings.

### Read the result

- Look for two Cx peers, successful AKA challenges, `SUBSCRIBE reg: 200`, a NOTIFY and deregistration. UAR, MAR, SAR and LIR counters confirm HSS exchanges.
- Both phones then register. The first calls `tel:+447700900003`. The probe checks ten PCMA RTP payloads each way, a successful BYE and one SIP MESSAGE at the receiving phone. The LTE test also checks detachment and S1 release.
- The script checks for zero active calls and media sessions. A successful run ends with `PASS`.

If Cx peers stay closed, check the two peer names, the HSS listener and member scope. If the call fails after registration, check the recipient's SIP and telephone identities and the on-net prefix. If RTP times out, check the advertised relay address and both directions of the UE route.

Physical radio access, handset IPsec, sustained quality under load, audible speech, carrier interconnect, SMS over IP and emergency calling need separate tests. The probe validates the AKA network authentication code and accepts any valid sequence number for the synthetic SIM.
