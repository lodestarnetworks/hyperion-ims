# Join two IMS nodes

Start with two idle [service installations](INSTALL.md) on a private network. Use the same IMS domain and distinct node names. Replace the documentation addresses below with addresses assigned to your hosts. Permit TCP 7946 between peers for the TLS cluster link. SIP, Diameter and media need their own routes and firewall rules.

## 1. Prepare each node

Merge these settings into `/etc/hyperion-ims/hyperion-ims.yaml` on the first node. On the second, use `core-b` and `192.0.2.11:7946`. Set `node.site` to the local site on each machine. Keep clustering disabled until the node has its own certificate.

```yaml
node:
  name: core-a
  site: lab
cluster:
  enabled: false
  listen: "192.0.2.10:7946"
  share: []
  pools:
    scscf: scscf.ims.mnc001.mcc001.3gppnetwork.org
scscf:
  name: "sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060"
```

Give both S-CSCFs the same pool name for the HSS. Assign each Diameter function a unique `origin_host` and authorise each peer on the HSS. Advertise SIP listeners reachable from the other node. Use `cluster.sip_listeners` to limit the advertised list if some listeners are local only.

## 2. Create the cluster on core-a

Run `init` once. Back up `ca-key.pem` securely. A node holding that key can admit new members. Cluster files default to `<data.dir>/cluster`.

```bash
cfg=/etc/hyperion-ims/hyperion-ims.yaml
sudo /usr/local/bin/hyperion-ims cluster init -config "$cfg" -name lab
```

Set `cluster.enabled: true` on core-a, then start the cluster link and issue a one-use token.

```bash
sudo /usr/local/bin/hyperion-ims -config "$cfg" -check &&
  sudo systemctl restart hyperion-ims
sudo /usr/local/bin/hyperion-ims cluster token -config "$cfg" -ttl 10m
```

## 3. Join core-b

Transfer the token privately. In a trusted Bash terminal on core-b, paste only the token at the prompt. It is passed as a process argument during the join.

```bash
cfg=/etc/hyperion-ims/hyperion-ims.yaml
read -rs -p 'Join token ' token
echo
sudo /usr/local/bin/hyperion-ims cluster join -config "$cfg" -token "$token"
unset token
```

After a successful join, set `cluster.enabled: true` and add the printed peers under `cluster`, for example `peers: ["192.0.2.10:7946"]`. Keep core-b's own listen address.

```bash
sudo /usr/local/bin/hyperion-ims -config "$cfg" -check &&
  sudo systemctl restart hyperion-ims
sudo /usr/local/bin/hyperion-ims cluster status -config "$cfg"
```

## 4. Verify and plan for failures

`cluster status` reads local files. Check live membership on both consoles under **Cluster** or via authenticated `GET /api/v1/cluster`. Register one test subscriber through each node, check that both registrations appear on both nodes and place a call in each direction.

- `share: []` keeps configuration edits local. Omitting `share` synchronises `routing`, `emergency` and `sip_guard` by default. Subscriber state, including registrations, replicates separately.
- Avoid concurrent edits during a partition. Resynchronise a node offline longer than `cluster.tombstones` (seven days by default) before returning it to service.
- A pool prefers local and same-site members. Defaults mark a silent peer dead after five seconds and allow four seconds for the first response before trying another member. This example leaves floating addresses disabled. Pooling alone gives no assurance that a handset's IPsec connection or an existing call will survive a node failure.
