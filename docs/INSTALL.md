# Install Hyperion IMS from scratch

Use a fresh Linux host for your first installation. This guide builds a single node with a web console. The normal installation runs under systemd and starts after a reboot.

**Just trying it out?** Follow steps 1 and 2 to build, then jump to the [temporary two-phone lab](HYPERION.md#run-the-temporary-lab). That route requires no existing HSS, SIM card or radio and installs no service. The [Open5GS](OPEN5GS.md) and [VectorCore](VECTORCORE.md) guides also include self-contained EPC tests.

## 1. Prepare Linux

The examples use Ubuntu 24.04 on x86-64. For a persistent installation you need systemd, a C compiler and Go 1.26 or later. The full Hyperion gateway and VectorCore exercises use Go 1.27. Install the [Go toolchain](https://go.dev/doc/install) if your system version is older.

```bash
sudo apt-get update
sudo apt-get install -y build-essential ca-certificates git curl
go version
```

PCMA and PCMU work for the initial test. For additional audio codec support on Ubuntu, install the optional libraries before starting the service.

```bash
sudo apt-get install libopencore-amrnb0 libopencore-amrwb0 libvo-amrwbenc0 libopus0 libbcg729-0
```

## 2. Build and copy the binaries

If you already have the source archive, extract it and enter the `hyperion-ims` directory. Otherwise clone the repository. Use a normal user for the build.

```bash
git clone https://github.com/lodestarnetworks/hyperion-ims.git
cd hyperion-ims
make build
./bin/hyperion-ims version
```

For a service installation, copy the executable outside the checkout. The generated unit starts the exact executable that runs the `install` command. Its filesystem restrictions hide home directories. The optional probe can remain in the checkout.

```bash
sudo install -m 0755 bin/hyperion-ims /usr/local/bin/hyperion-ims
```

## 3. Prepare the EPC and choose a configuration

A working phone needs three things before the first call.

1. **An IMS data connection.** Give the test subscriber an `ims` APN with QCI 5 for signalling. Keep the internet APN if used. Configure the gateway to send the P-CSCF IP in PCO and give the IMS host a return route to the UE subnet.
2. **The same identity on the SIM and HSS.** Match the IMSI and authentication settings. Give each subscriber a distinct telephone number, an IMS profile and matching public identities. The phone usually registers with its IMSI-derived identity and receives its telephone identity in the registration response.
3. **Two Cx connections.** Authorise `icscf.<IMS domain>` and `scscf.<IMS domain>` on the HSS. The Diameter destination realm can differ from the IMS home domain. The setup command uses `hss.<HSS realm>` as the peer name. Check it against the HSS Origin-Host.

Select the guide for **one** core and use its setup example, or run the interactive wizard below. Run setup once. It refuses to overwrite an existing configuration by default.

| Core | Settings that differ |
| --- | --- |
| [Open5GS](OPEN5GS.md) | HSS version, freeDiameter peers, SMF P-CSCF, separate PCRF |
| [VectorCore](VECTORCORE.md) | IMS service profile and telephone alias, SMF APN, UPF route, subscriber address for Rx |
| [Hyperion HSS, MME and SGW/PGW](HYPERION.md) | Member permissions, Cx peers, APN profile and optional Gx rules |

```bash
sudo /usr/local/bin/hyperion-ims setup
```

For an all-in-one node, choose `all`. Use these prompts as a checklist.

| Prompt | Meaning and example |
| --- | --- |
| MCC, MNC and domain | Test PLMN `001/01` gives `ims.mnc001.mcc001.3gppnetwork.org`. Preserve leading zeros. |
| Country code | Numbering plan, e.g. `44` for the UK. This is separate from the MCC. |
| P-CSCF / UE address | IP assigned to this machine that the UEs can reach. Use the same IP in gateway PCO. |
| Core address | For one node, `127.0.0.1` keeps I-CSCF and S-CSCF local. |
| HSS address and realm | Use the actual Diameter host and port, e.g. `127.0.0.8:3868` and `localdomain` for a local HSS using those settings. |
| HSS is also PCRF | Choose no for initial registration. Enable Rx when the PCRF, Gx and subscriber rules are ready. |
| IPsec | Use the device's required access security. What a phone with IPsec asks or answers counts only over its own security association. A hang-up counts from anywhere. `pcscf.unprotected: allow` turns this off. By default the phones are offered integrity protection without encryption first, so that others on the way can read the signalling. To have it encrypted, set `pcscf.ipsec.encryption: [aes-cbc, des-ede3-cbc, "null"]` and try it with your phones. The software-only lab uses unprotected SIP on an isolated network. |
| Public address and media | Leave the public address empty when the relay is directly reachable. The default relay range is UDP 30000–39999. |
| Console | Keep `127.0.0.1:19080` for local administration. |
| Services | Start with no for a basic routing check. Enable the telephony application server for features such as voicemail. |

Pass `-on-net 447700900 -reg-event` to `setup` to set a test number prefix and turn on registration events. Otherwise edit the generated YAML before starting. Merge these keys into their existing sections, replacing the example prefix with numbers served by your HSS. Use digits without a leading plus.

```yaml
routing:
  on_net: ["447700900"]
pcscf:
  subscribe_reg_event: true
scscf:
  reg_event: true
```

Setup prints a generated password for `admin`. Keep the terminal private. The configuration is in `/etc/hyperion-ims/hyperion-ims.yaml`, the console password is in `/etc/hyperion-ims/env`, and service data lives under `/var/lib/hyperion-ims`. Keep these files private and out of source control.

## 4. Validate and start at boot

If your core guide already ran `install`, continue with the status checks.

```bash
sudo /usr/local/bin/hyperion-ims -check
sudo /usr/local/bin/hyperion-ims install
systemctl is-enabled hyperion-ims
systemctl is-active hyperion-ims
curl -fsS http://127.0.0.1:19080/readyz
curl -fsS http://127.0.0.1:19080/metrics | grep '^ims_diameter_open_peers'
```

Expect `configuration OK`, `enabled`, `active` and `ready`. While the HSS connection is down, `/readyz` still answers exactly `ready` (registered phones keep working); `/readyz?verbose=1` adds a line under it naming each function without one, and a monitor that should treat that as not ready asks for `/readyz?diameter=1`. With one HSS, look for at least one open peer on each of `icscf` and `scscf`. The console's Getting started page reports Cx connectivity. To reach a remote console, run `ssh -L 19080:127.0.0.1:19080 user@ims-host` from your computer, then open [the local address](http://127.0.0.1:19080). Closing this tunnel leaves IMS running.

Keep Diameter, internal CSCFs and management ports private. The default service runs with elevated privileges for Linux XFRM. Use a dedicated host and trusted configuration. Allow only the intended UE networks to reach the P-CSCF on UDP/TCP 5060 and the selected UDP relay ports. Handsets using IMS IPsec also require ESP and negotiated protected SIP ports. The default P-CSCF ports are 5100 and 5101. Consult `pcscf.ipsec` for overrides.

## 5. Check your first call

Attach two provisioned test devices. Check that each receives its own IMS address and the correct P-CSCF. Expect an initial SIP 401 challenge, then an authenticated REGISTER and 200 OK. Verify both public numbers in the console, dial the other test number, check audio in both directions and hang up.

```bash
curl -fsS http://127.0.0.1:19080/metrics |
  grep -E '^ims_(auth_total|diameter_requests_total|calls\{|media_relay_sessions|media_rtp_packets_)'
sudo journalctl -u hyperion-ims -n 60 --no-pager
```

| Symptom | First check |
| --- | --- |
| No REGISTER reaches IMS | IMS APN, P-CSCF PCO, UE route and handset IMS profile |
| Repeated 401 or a 403 | HSS identity, subscriber authorisation, SIM credentials and access security |
| SIP 480 | Cx result codes, HSS version, assigned S-CSCF and called user's number aliases |
| Call connects but one side is silent | SDP relay address, both UE routes, UDP port range, transport MTU and codec overlap |
| No QCI 1 bearer | Rx peer, PCRF's IP-to-subscriber mapping, Gx policy and bearer acceptance |

For a configuration change, back up the YAML and credentials privately, run `-check` and use `sudo systemctl reload hyperion-ims` for reloadable settings. Check the journal for any required restart. Schedule listener or network changes for an idle lab. Keep configuration and service data when removing an installation. To stop automatic startup and stop the service on an idle test machine, use `sudo systemctl disable --now hyperion-ims`.

The sample networks provide local calls. They contain no carrier trunk or emergency calling service. Use synthetic destinations for acceptance tests.
