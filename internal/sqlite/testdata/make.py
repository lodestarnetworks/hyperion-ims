"""Makes the reader's test databases with Python's sqlite3 module and the
expected rows as JSON. Run from this directory: python3 -I make.py"""
import base64, json, os, random, sqlite3

def dump(path, tables):
    out = {}
    con = sqlite3.connect(path)
    for t in tables:
        cur = con.execute("SELECT * FROM %s ORDER BY rowid" % t)
        cols = [d[0] for d in cur.description]
        rows = []
        for r in cur.fetchall():
            row = []
            for v in r:
                if isinstance(v, bytes):
                    row.append({"blob": base64.b64encode(v).decode()})
                elif isinstance(v, float):
                    row.append({"float": repr(v)})
                else:
                    row.append(v)
            rows.append(row)
        out[t] = {"columns": cols, "rows": rows}
    con.close()
    with open(path + ".json", "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)

def fresh(path, page_size, encoding=None):
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    con.execute("PRAGMA page_size=%d" % page_size)
    if encoding:
        con.execute("PRAGMA encoding='%s'" % encoding)
    return con

random.seed(7)
# FreeSWITCH mod_voicemail's tables, as it creates them.
con = fresh("freeswitch.db", 1024)
con.executescript("""
CREATE TABLE voicemail_msgs (
   created_epoch INTEGER,
   read_epoch    INTEGER,
   username      VARCHAR(255),
   domain        VARCHAR(255),
   uuid          VARCHAR(255),
   cid_name      VARCHAR(255),
   cid_number    VARCHAR(255),
   in_folder     VARCHAR(255),
   file_path     VARCHAR(255),
   message_len   INTEGER,
   flags         VARCHAR(255),
   read_flags    VARCHAR(255),
   forwarded_by  VARCHAR(255)
);
CREATE TABLE voicemail_prefs (
   username        VARCHAR(255),
   domain          VARCHAR(255),
   name_path       VARCHAR(255),
   greeting_path   VARCHAR(255),
   password        VARCHAR(255)
);
""")
for i in range(400):
    user = "4416329607%02d" % (i % 9)
    con.execute("INSERT INTO voicemail_msgs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (1764000000 + i * 977, 0 if i % 3 else 1764100000 + i, user, "192.0.2.3", "uuid-%04d" % i, "Caller %d" % i,
         "0207946%04d" % i, "inbox", "/usr/local/freeswitch/storage/voicemail/default/192.0.2.3/%s/msg_uuid-%04d.wav" % (user, i),
         5 + i % 40, "save" if i % 7 == 0 else "", "B_NORMAL" if i % 5 else "A_URGENT", ""))
con.execute("INSERT INTO voicemail_prefs VALUES (?,?,?,?,?)", ("441632960700", "192.0.2.3", "", "/x/greeting_1.wav", "4321"))
con.commit(); con.close()
dump("freeswitch.db", ["voicemail_msgs", "voicemail_prefs"])

# Edge cases: small pages, overflow, rowid aliases, every integer size,
# floats, blobs, NULLs, Unicode, and a column added later.
con = fresh("edge.db", 512)
con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER, f REAL, s TEXT, b BLOB)")
vals = [0, 1, -1, 127, -128, 32767, -32768, 8388607, -8388608, 2**31 - 1, -2**31, 2**47 - 1, -2**47, 2**63 - 1, -2**63]
for i, v in enumerate(vals):
    con.execute("INSERT INTO t (n, f, s, b) VALUES (?,?,?,?)", (v, v / 3.0, "héllo ✓ %d" % i, bytes([i]) * i))
con.execute("INSERT INTO t (id, n, f, s, b) VALUES (1000, NULL, NULL, NULL, NULL)")
con.execute("INSERT INTO t (n, s, b) VALUES (?,?,?)", (5, "x" * 5000, bytes(random.getrandbits(8) for _ in range(3000))))
con.execute("ALTER TABLE t ADD COLUMN later TEXT")
con.execute("INSERT INTO t (n, later) VALUES (6, 'added')")
con.execute('CREATE TABLE "odd ""name""" ("quoted col" TEXT, [bracket] INT, `tick` INT, CONSTRAINT pk PRIMARY KEY ("quoted col"))')
con.execute('INSERT INTO "odd ""name""" VALUES (?,?,?)', ("a", 1, 2))
con.commit(); con.close()
dump("edge.db", ["t", '"odd ""name"""'])

con = fresh("utf16.db", 4096, "UTF-16le")
con.execute("CREATE TABLE u (s TEXT)")
con.execute("INSERT INTO u VALUES (?)", ("Ünïcödé ✓ 𝄞",))
con.commit(); con.close()
dump("utf16.db", ["u"])
