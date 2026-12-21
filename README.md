# Hyperion IMS

Hyperion IMS is a Linux IP Multimedia Subsystem written in Go. One service can register LTE phones against an HSS, route calls between subscribers and relay the audio. It includes the P-CSCF, I-CSCF and S-CSCF, a web console, a SIP test client and optional telephony services such as voicemail, call forwarding and call waiting.

The packet core supplies LTE attachment and the IMS data connection. The HSS supplies subscriber identities and authentication vectors. Hyperion IMS handles SIP registration, call setup and media. You can keep your existing EPC.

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

The installer enables and starts the systemd service. You can close the terminal. The console defaults to [127.0.0.1:19080](http://127.0.0.1:19080). A `ready` response confirms a SIP listener is up. Check the [Diameter peers and first call](docs/INSTALL.md#5-check-your-first-call) separately.

### Try a call without installing a service

The [temporary lab](docs/HYPERION.md#run-the-temporary-lab) uses a separate Linux network namespace and public test SIMs. With the Hyperion HSS checkout alongside this repository and the lab prerequisites installed, run `./deploy/lab/smoke.sh`. Add `--epc` with the MME and gateway checkouts to carry SIP and audio packets over LTE bearers. Use `--qci1` to check dedicated voice bearers. The Open5GS and VectorCore guides have separate full EPC exercises.

### Operations and development

- [Routing and the optional subscriber directory](docs/ROUTING.md)
- [Clustering](docs/CLUSTER.md) and [call scripts](docs/SCRIPTS.md)
- Run `make check` for vet, Go tests, builds and console number-format tests. Use `make race` for the Go race detector. Run tests on an idle lab machine with loopback ports available. Tests that require extra devices, codecs or configured backends report skips.
- The kernel media forwarder is optional. Its embedded object is built from [forward.c](internal/ebpf/bpf/forward.c). Rebuild it from that directory with the command in the source header. The [SQLite fixtures](internal/sqlite/testdata/make.py) are synthetic.
- The optional media libraries load at runtime. External codecs, SIM data, operator configurations and carrier credentials are outside this source distribution.

### Licence

[Apache License 2.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.txt) for dependency licences.
