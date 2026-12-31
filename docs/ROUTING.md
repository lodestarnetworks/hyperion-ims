# Route calls and messages

For a [single-node lab](INSTALL.md), start with a prefix served by your HSS. Merge this fragment into the existing YAML. Write international numbers as digits without `+`.

```yaml
routing:
  on_net: ["447700900"]
  fallback_to_rules: false
```

A matching number goes to the home I-CSCF. Set `fallback_to_rules: true` only if a 404 or 604 from that lookup should allow a prefix match to proceed to the routing rules. Rules run in order and the first match wins.

If you set `routing.hook.url`, the routing engine posts JSON to that URL before evaluating ordinary rules. Return HTTP 200 with `{"action":"continue"}` to use the rules, `{"action":"reject","code":403}` to deny a request or `{"action":"route","trunks":["lab"]}` to use a configured trunk named `lab`. A hook error falls back to rules by default. Set `routing.hook.on_error: reject` for SIP 503 instead. See the [request and response fields](../internal/routing/hook.go).

## Require the relay on an outbound carrier route

For ordinary calls sent by the S-CSCF to a carrier, `anchor_media` alone requests a relay but permits existing fallback behaviour. To refuse the call when a relay cannot be provided, set both options on the trunk. In the console, select **Anchor media** and **Require the relay** together. Merge these example fields into the existing configuration. Keep the site's other trunks, addresses, media interfaces and rules.

```yaml
scscf:
  media: builtin
routing:
  trunks:
    - id: lab
      enabled: true
      address: carrier.example.test:5060
      transport: udp
      anchor_media: true
      require_media_relay: true
```

The flag defaults to false. It requires `anchor_media: true` and `scscf.media` set to `builtin` or `rtpengine`. Configure and qualify the chosen relay separately. A route with any enabled mandatory trunk inherits that requirement for the call, even when the primary is skipped. A direct backup is skipped. An anchored backup must also succeed in relaying the media. Trunk failover does not create another relay pool.

- If the initial offer has no available relay or no free eligible port pairs, the call fails locally with 503 before reaching the carrier. Unsupported active streams or ambiguous media descriptions can produce 488. Test supplementary MIME bodies, delayed offers and early media against the intended peer.
- When a carrier has already accepted and the initial answer cannot be relayed, the proxy attempts to acknowledge and clear the downstream dialog. Repeated answers receive another ACK. The per-branch refusal cache covers up to `scscf.max_contacts` distinct answer tags, with a minimum of one. Investigate any `fork_limit` event.
- Track `ims_trunk_relay_rejections_total{stage,reason}` separately from `ims_media_unanchored_total`. A refusal at the offer, provisional, answer or dialog stage is an event. A single call can cause several events. Investigate `no_ports` against the eligible interface pool even when the overall relay has space.
- Existing tracked calls retain their policy through a configuration change. Upgrade peers together and mark each required backup explicitly. Losing all replicated state can lose an inherited policy. A replica without the original media binding can reject a new negotiation and still allow hangup. This setting does not enable media replication or change the separate SIP account media path.

For a lab rollback, restore the prior trunk settings for new calls. Drain existing dialogs before returning to an older binary and its matching configuration. Check both directions of audio and confirm that call slots and relay allocations return to their starting values. For the synthetic regression cases run `go test -count=1 -run TestTrunkRelay ./internal/app` in an isolated environment.

## Spread ordinary retries after local overload

Set `admission.retry_after_max_seconds` to an integer from 1 to 300 to include a Retry-After value between one and that many seconds on ordinary SIP requests refused locally for lack of server transaction or handler capacity. The advice stays consistent for retransmissions while the process and setting remain unchanged. Zero or omission restores the previous 503 without this header. Forwarded carrier responses and reserved traffic keep their existing behaviour. Measure how peers act on this advice before relying on it for surge recovery.

The [lab probe](../cmd/hyperion-ims-probe/README.md) can register a known population, refresh a seeded subset and measure paced audio in both directions. Check generator misses alongside service errors.

## Optional PostgreSQL directory

Use this when a prefix contains numbers served by different networks. The directory is off by default. **Check inbound trunk compatibility first.** Enabling it limits incoming trunk traffic to INVITE (other methods get 405) and UK numbers matching `^44[1-9][0-9]{8,9}$`. Before DID mapping, a number must be local or belong to a SIP account. Unknown numbers get 404. A directory refusal takes precedence.

Create these tables in an empty lab database, or supply views with the same required columns. Grant the IMS reader schema usage and SELECT on both objects.

```sql
CREATE SCHEMA IF NOT EXISTS hyperion;
CREATE TABLE hyperion.ims_routing_directory (
  msisdn text PRIMARY KEY CHECK (msisdn ~ '^[1-9][0-9]{6,14}$'),
  active boolean NOT NULL,
  retired boolean NOT NULL
);
CREATE TABLE hyperion.ims_routing_status (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  observed_at timestamptz NOT NULL
);
```

Your provisioning process must publish the complete directory and its **one** status row in the same transaction. Set `observed_at` to the time the source data was verified. Refresh well within two minutes. Leave the timestamp unchanged if a refresh fails. IMS only reads these tables.

Merge the following settings after the first complete refresh. Use a protected password file readable by the service and a trusted CA for your database. The directory reuses `accounts.sync` connection settings even with SIP accounts disabled. If accounts are enabled, check their separate sync query and permissions as well.

```yaml
accounts:
  sync:
    dsn: "postgres://ims_reader@db.example.test:5432/ims?sslmode=verify-full&sslrootcert=/etc/hyperion-ims/db-ca.pem"
    password_file: /etc/hyperion-ims/reader.password
routing:
  ims_directory: true
```

For INVITE and MESSAGE, the [lookup](../internal/routing/directory.go) replaces prefix classification of numbers matching `^[1-9][0-9]{6,14}$`. The optional Go regular expression `routing.directory_exempt` skips the lookup and retains prefix handling.

| Lookup result | Outcome |
| --- | --- |
| Active and not retired | Local, with no fallback to trunk rules |
| Inactive or retired | SIP 480 |
| Absent from a fresh directory | External unless `routing.directory_reserved` matches, in which case it stays local |
| Missing, multiple or null status, older than 120 seconds or over 30 seconds ahead of database time | SIP 503 |
| Duplicate target rows, null flags, database error or timeout | SIP 503 |

The two-second lookup budget includes waiting for one of 16 slots. A failed lookup never falls back to prefixes or trunks. The freshness check is independent of `accounts.sync.max_age`.

## Compare rules before applying them

In **Routing**, open **Add rule** or **Edit**, then expand **Preview calls before applying**. Enter invented numbers, choose a direction and select **Compare routes**. The table compares the active rules with the draft at the same instant. Review the matched rule, rewritten number, trunk order, dialled digits and any disabled trunks. Expand **Rules checked** to see where evaluation stopped. Editing a field clears the comparison. Applying the change is a separate action.

Administrators can also send a JSON body to `POST /api/v1/routing/preview`. The draft replaces the whole rules array for this calculation. An empty array models removing all rules. For example, this draft rejects one sample range and leaves other numbers to the home network.

```json
{
  "rules": [
    {
      "id": "sample",
      "priority": 10,
      "enabled": true,
      "match": {"direction": "originating", "prefixes": ["442079460"]},
      "action": "reject",
      "code": 486
    }
  ],
  "calls": [
    {"number": "020 7946 0123", "source": "192.0.2.10"},
    {"number": "+447700900001"}
  ]
}
```

Supply 1 to 32 synthetic INVITEs and at most 256 rules in a request up to 256 KiB. Each rule can list up to 32 trunks. Rule IDs and rewrite replacements are limited to 128 bytes each. Optional `when` takes an RFC 3339 timestamp. The node evaluates schedules in its own time zone. Each sample accepts `number`, `from`, `source` and `direction`. Originating samples can include a portability `routing_number`. Inbound samples require a configured `trunk` ID and accept a numeric caller.

The editor sets `inherit_headers` to true and omits all rule headers. In this mode the node retains header operations by matching rule ID, keeping their values out of the request. The default for API callers is a complete replacement, including headers.

The response counts changed decisions and shows the active and candidate paths for each sample. A different rule trail alone does not count as a changed decision. Changes to headers or rejection text are flagged without returning their values.

This preview uses the selected node's current prefixes, number plan and trunk definitions. It skips routing hooks, ENUM, the IMS directory, subscriber lookups, home-network retries, admission checks and carrier health. A matching rule cannot establish reachability or successful call setup. The preview places no calls, saves no configuration and sends no synthetic traffic to a carrier.

## Check your changes

Run `sudo /usr/local/bin/hyperion-ims -check` and follow the [reload instructions](INSTALL.md). Use the console route tester with a synthetic originating number such as `+447700900001`. The single-number tester can query the configured IMS directory. Both tools skip the routing hook. Verify active, inactive and absent numbers, then let the lab snapshot expire and check for 503. Test inbound DID handling and two-way audio separately with lab endpoints.
