# Answer a service number with a script

This lab service answers `8181`, plays a one-second 440 Hz tone and hangs up. It needs Python 3 and the telephony application server (TAS). On a fresh all-in-one [installation](INSTALL.md), choose services in the wizard or use `setup -services yes`. On an existing node, check that `tas.enabled` is true, `tas.attach` is `all` with a local S-CSCF, and the TAS media address and UDP ports are reachable.

## 1. Install the program

Save this as `tone.py`. The TAS launches one process per call, with the IMS service's privileges and working directory `/`. Use trusted, administrator-owned programs in a protected directory.

```python
import sys

if sys.stdin.readline().rstrip() != "hyperion-script 1":
    sys.exit(1)
for line in sys.stdin:
    if line.rstrip() == "start":
        break
else:
    sys.exit(1)

for command in ("answer", "play\ttone_stream://%(1000,0,440)", "hangup"):
    print(command, flush=True)
    status = sys.stdin.readline().rstrip().split("\t", 1)[0]
    if status != "ok":
        break
```

```bash
sudo install -D -m 0644 tone.py /usr/local/lib/hyperion-ims/tone.py
```

The [line protocol](../internal/tas/script.go) sends the version, tab-separated `var` records and `start` on stdin. Write one command per line to stdout, flush and read one reply. The first reply field is `ok`, `err` or `gone`. Use tabs between fields and escape embedded tabs, newlines, carriage returns and backslashes as `\t`, `\n`, `\r` and `\\`. Send diagnostics to stderr.

## 2. Add the service

Choose an unused lab number. Merge this item into the existing `tas.numbers` list before any broader matching pattern. Keep the other service numbers in place.

```yaml
tas:
  numbers:
    - number: "8181"
      name: Lab tone
      app: script
      command: ["/usr/bin/python3", "/usr/local/lib/hyperion-ims/tone.py"]
```

The command is an argument list executed directly. For recorded prompts, `play` also accepts WAV paths. Restrict TAS file playback with `tas.scripts.allow`, a list of directories. An empty list allows all readable files. This setting does not sandbox the program.

## 3. Test a call

```bash
sudo /usr/local/bin/hyperion-ims -check &&
  sudo systemctl reload hyperion-ims
sudo journalctl -u hyperion-ims -n 30 --no-pager
```

Dial `8181` from a registered lab subscriber. If the call returns 503, check the interpreter and script paths and make sure the program sends its first answer within 20 seconds. If it connects silently, check the negotiated codec and the RTP path to the TAS. Remove the list item and reload to retire the service.
