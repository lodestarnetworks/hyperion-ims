# Hyperion IMS

**One Linux service. An entire VoLTE call, from SIM authentication to two-way audio.**

Hyperion IMS brings VoLTE call control, a media relay, subscriber calling features and a web console together in one Linux service written in Go. Run it with your existing LTE packet core and subscriber database (HSS). Start with two simulated phones, then work through the same call on your own equipment.

[Install Hyperion](docs/INSTALL.md) | [Try the two-phone lab](docs/HYPERION.md#run-the-temporary-lab) | [Release notes](docs/RESILIENCE.md) | [Compare VectorCore IMS and Kamailio IMS](COMPARISON.md)

## The Resilience Release

**Two phones ring. One answers. The other stops ringing. The conversation should carry on.**

That simple promise takes coordination. Both phones can reply at almost the same time. One might use encrypted audio while the other uses plain RTP. Hyperion now tracks the ringing phones together, keeps the media path with the phone that answers and clears the unused branch. [See the encrypted ring-group test](internal/app/accounts_forks_srtp_test.go).

The bigger change is what happens when something goes wrong. A stalled sync should never convince one site that another has gone offline. A faulty call script should never drop every other call on the server. This release brings those goals into the software and more than doubles the automated Go test suite.

| What changes | What it means for a network |
| --- | --- |
| [Call ownership](internal/accounts/dialog_target.go) | Home Voice checks the call record, sender and destination before relaying an instruction to change or end a call. |
| [Forwarding](internal/tas/forwarding.go) and [transfers](internal/tas/transfer_proof.go) | Forwarded calls follow outbound restrictions and applicable credit checks. The upgraded edge can tie a transfer request to the subscriber’s device. |
| [Fault containment](internal/safe/safe.go) and [SMS queue limits](internal/smsc/limits_test.go) | Many software faults can end a single task while other calls continue. A busy sender has less scope to crowd out other users. |
| [Cluster health](internal/cluster/liveness_test.go) | A slow copy of subscriber data need not make a healthy peer look offline. |
| [Service health](internal/api/health.go) | The service exercises its timers, workers and responsive SIP listeners so monitoring can tell when work has stalled. |

**607 additional Go tests and 10 new fuzz targets** cover areas including call handling, media, recovery and unusual inputs. [Read the upgrade notes and test scope](docs/RESILIENCE.md) before moving an existing installation.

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
- [Clustering](docs/CLUSTER.md) and [call scripts](docs/SCRIPTS.md)
- Run `make check` for vet, Go tests, builds and console number-format tests. Use `make race` for the Go race detector. Run tests on an idle lab machine with loopback ports available. Tests that require extra devices, codecs or configured backends report skips.
- The kernel media forwarder is optional. Its embedded object is built from [forward.c](internal/ebpf/bpf/forward.c). Rebuild it from that directory with the command in the source header. The [SQLite fixtures](internal/sqlite/testdata/make.py) are synthetic.
- The optional media libraries load at runtime. External codecs, SIM data, operator configurations and carrier credentials are outside this source distribution.

### Licence

[Apache License 2.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.txt) for dependency licences.
