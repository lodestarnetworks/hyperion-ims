# Hyperion IMS

**One Linux service. An entire VoLTE call, from SIM authentication to two-way audio.**

Hyperion IMS brings VoLTE call control, a media relay, subscriber calling features and a web console together in one Linux service written in Go. Run it with your existing LTE packet core and subscriber database (HSS). Start with two simulated phones, then work through the same call on your own equipment.

[Install Hyperion](docs/INSTALL.md) | [Try the two-phone lab](docs/HYPERION.md#run-the-temporary-lab) | [What changed](CONTINUITY.md) | [Compare VectorCore IMS and Kamailio IMS](COMPARISON.md)

## The Call Continuity Release

**What if a voice server could disappear halfway through a call and the next server knew how to finish it?**

The breakthrough is how much of the conversation can survive a change of server. Hyperion can give a standby the state of an answered call, the media it needs to carry and the charging work still outstanding. And when a caller reports silence, an engineer can follow that call across the network from a single phone number.

| On the previous Hyperion IMS | With the Call Continuity Release |
| --- | --- |
| An engineer pieced together registrations, events and call records. | [Number lookup](docs/OPERATIONS.md) brings together the serving node, last failure, latest call, audio in each direction and policy and charging replies. |
| The serving core could fail while the original phone connection and audio relay stayed up. | [Recovery options](docs/CLUSTER.md#phones-on-a-floating-address) can prepare a standby to continue eligible answered calls when the phone-facing edge also changes. |
| A packet counter could show that audio had flowed. | Compare gaps at each relay, then [rehearse a real route change](docs/ORDINARY-LAB.md#check-a-lost-reply-after-a-real-route-change) with the first confirmation deliberately lost. |
| Operators compared configuration files and coordinated shutdowns. | [Preview a restore](docs/OPERATIONS.md#review-a-configuration-restore), test a route and [drain a server](docs/MAINTENANCE.md) while watching unfinished calls and records. |

[Compare both releases feature by feature](CONTINUITY.md) | [See the previous release](docs/RESILIENCE.md)

### Try the operations console in a minute

Download [the offline demonstration](https://github.com/lodestarnetworks/hyperion-ims/raw/refs/heads/main/docs/number-lookup.html) and open the file in your browser. Explore 15 fictional cases using the same number lookup renderer as the server. It needs no account, network connection or running IMS.

[![An offline lookup shows the serving node, call path and two directions of audio in a fictional example](docs/number-lookup.png)](CONTINUITY.md#try-the-console)

Recovery features are opt-in. Keeping an answered call depends on the surviving network paths, compatible standby state and exclusive control of the service address. [Check the deployment limits](CONTINUITY.md#what-happens-when-the-serving-process-disappears) before enabling them.

## What runs where

Hyperion can run the P-CSCF, I-CSCF and S-CSCF together with the telephony application server. The built-in relay handles audio without a separate media daemon. Operators with an existing [RTPengine deployment](internal/media/media.go) can use that instead. The packet core supplies LTE attachment and the IMS data connection. The HSS supplies subscriber identities and authentication vectors.

## Start here

| Goal | Guide |
| --- | --- |
| Build on a fresh Linux machine, create the configuration and start at boot | [Install Hyperion IMS](docs/INSTALL.md) |
| Connect Open5GS and select the right HSS compatibility setting | [Open5GS setup](docs/OPEN5GS.md) |
| Connect the VectorCore MME, HSS, SGW, SMF and UPF | [VectorCore setup](docs/VECTORCORE.md) |
| Connect Hyperion HSS, MME and gateways, or try two simulated phones | [Hyperion setup and lab](docs/HYPERION.md) |
| Check the exact EPC versions, test results and limits | [Interoperability results](docs/TESTS.md) |

### Build and install

Use Linux with a C compiler and Go 1.26 or later. See [prerequisites](docs/INSTALL.md#1-prepare-linux) for package commands. Run the build as an ordinary user.

```bash
git clone https://github.com/lodestarnetworks/hyperion-ims.git
cd hyperion-ims
make build
sudo install -m 0755 bin/hyperion-ims /usr/local/bin/hyperion-ims
```

Pick **one** core guide above for the setup command. For an interactive setup on a fresh machine, use the following instead. The wizard prints a new console password. Keep that terminal private.

```bash
sudo /usr/local/bin/hyperion-ims setup
sudo /usr/local/bin/hyperion-ims -check
sudo /usr/local/bin/hyperion-ims install
systemctl is-enabled hyperion-ims
systemctl is-active hyperion-ims
curl -fsS http://127.0.0.1:19080/readyz
```

The installer enables and starts the systemd service. You can close the terminal. The console defaults to [127.0.0.1:19080](http://127.0.0.1:19080). Use `/readyz?diameter=1` if readiness must include the HSS link. Verify [two-way audio on a test call](docs/INSTALL.md#5-check-your-first-call) separately.

### Try a call without installing a service

The [temporary lab](docs/HYPERION.md#run-the-temporary-lab) uses a separate Linux network namespace and public test SIMs. With the Hyperion HSS checkout alongside this repository and the lab prerequisites installed, run `./deploy/lab/smoke.sh`. Add `--epc` with the MME and gateway checkouts to carry SIP and audio packets over LTE bearers. Use `--qci1` to check dedicated voice bearers. The Open5GS and VectorCore guides have separate full EPC exercises.

### Operations and development

- [Contributing and testing changes](CONTRIBUTING.md)
- [Routing and the optional subscriber directory](docs/ROUTING.md)
- [Clustering](docs/CLUSTER.md), [losing a site without losing a call](docs/THREE-SITES.md) and [call scripts](docs/SCRIPTS.md)
- Run `make check` for vet, Go tests, builds and console number-format tests. Use `make race` for the Go race detector. Run tests on an idle lab machine with loopback ports available. Tests that require extra devices, codecs or configured backends report skips.
- The kernel media forwarder is optional. Its embedded object is built from [forward.c](internal/ebpf/bpf/forward.c). Rebuild it from that directory with the command in the source header. The [SQLite fixtures](internal/sqlite/testdata/make.py) are synthetic.
- The optional media libraries load at runtime. External codecs, SIM data, operator configurations and carrier credentials are outside this source distribution.

### Licence

[Apache License 2.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.txt) for dependency licences.
