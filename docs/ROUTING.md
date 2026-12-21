# Route calls and messages

For a [single-node lab](INSTALL.md), start with a prefix served by your HSS. Merge this fragment into the existing YAML. Write international numbers as digits without `+`.

```yaml
routing:
  on_net: ["447700900"]
  fallback_to_rules: false
```

A matching number goes to the home I-CSCF. Set `fallback_to_rules: true` only if a 404 or 604 from that lookup should allow a prefix match to proceed to the routing rules. Rules run in order and the first match wins.

If you set `routing.hook.url`, the routing engine posts JSON to that URL before evaluating ordinary rules. Return HTTP 200 with `{"action":"continue"}` to use the rules, `{"action":"reject","code":403}` to deny a request or `{"action":"route","trunks":["lab"]}` to use a configured trunk named `lab`. A hook error falls back to rules by default. Set `routing.hook.on_error: reject` for SIP 503 instead. See the [request and response fields](../internal/routing/hook.go).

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

## Check your changes

Run `sudo /usr/local/bin/hyperion-ims -check` and follow the [reload instructions](INSTALL.md). Use the console route tester with a synthetic originating number such as `+447700900001`. The tester can contact the configured hook. Verify active, inactive and absent numbers, then let the lab snapshot expire and check for 503. Test inbound DID handling and two-way audio separately with lab endpoints.
