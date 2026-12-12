# Zones.dns: reference

Every feature and setting in detail. The short overview is the [README](../README.md).

DNS daemon (Python/dnslib) + API (Django 6.1.3 / DRF 3.18.3) + GUI (Angular 22).
Zones and records live in the database; the daemon keeps a copy in memory and reloads it when the data changes, so changes made in the GUI take effect at once (within a second without Redis).
Internal zones are authoritative (RFC 1034/2308): inside a zone, a name that does not exist gets `NXDOMAIN` and a name without a record of the asked type gets an empty `NOERROR` answer, both with the `aa` flag and a generated SOA in the authority section; a CNAME to a name in another internal zone also returns that name's records. PTR queries for private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, link-local, loopback, `fc00::/7`) that no zone answers get NXDOMAIN at once (RFC 6303, `DNS_LOCAL_REVERSE=false` turns it off). Only names **outside** every internal zone are forwarded to `UPSTREAM_DNS` (with `DNS_AUTHORITATIVE=false` the missing names of an internal zone are forwarded too, for a zone that overrides only some names of a real domain) (default 1.1.1.1; several resolvers, comma separated, are tried in order).

Encrypted DNS (RFC 9462, DDR): `DNS_DDR` announces your DNS over TLS / HTTPS endpoints for `_dns.resolver.arpa`, so clients upgrade from plain DNS by themselves. DoH is served at `/dns-query` (`DNS_DOH=true`); DoT needs the nginx stream block in `deploy/nginx/dns-dot.conf`. `manage.py check_ddr` verifies them; `manage.py dnr_options` prints the same resolvers as DHCP / router-advertisement options (RFC 9463, DNR), and the built-in DHCP server (`manage.py rundhcp`: DHCPv4, DHCPv6 with addresses and prefix delegation, Router Advertisements, relay agents; everything off by default, leases in the *DHCP* page) sends them to the clients itself. No login on either: restrict them to your clients.

## Quick start (development)

```sh
python3 -m venv .venv && .venv/bin/pip install -r backend/requirements.txt
cd backend
cp .env.example .env                                   # then adjust the values (see "Configuration")
../.venv/bin/python manage.py migrate
../.venv/bin/python manage.py createsuperuser          # superuser and staff: needed for the GUI and the admin
../.venv/bin/python manage.py runserver 8000           # API
../.venv/bin/python manage.py rundns --port 5353       # DNS (port 53 needs root)
cd ../frontend && npm install && npx ng serve          # GUI at http://localhost:4200
dig @127.0.0.1 -p 5353 www.corp.lan
```

`ng serve` forwards `/api`, `/admin` and `/static` to the backend at `127.0.0.1:8000` (`frontend/proxy.conf.json`).
To use the GUI a user needs the **staff** flag; the Django admin is reserved to **superusers**.

## What is in the GUI

| Section | What it does |
|---|---|
| **Zones** | Forward and reverse zones (from a CIDR), records with a guided form for 13 types (A, AAAA, CNAME, MX, TXT, NS, PTR, SRV, NAPTR, HTTPS, CAA, SSHFP, TLSA), wildcards, enable/disable, notes, bulk actions, zone file import/export, automatic PTR records. `DEFAULT_ZONE` picks the zone opened by default. A zone can be switched off (switch next to its name): it is kept but not served, and its names are answered as if it did not exist. Record list sortable by type, host, IP / value or TTL (default: by IP; in a reverse zone "IP" is the full address and "host" the PTR name). Names in a value (CNAME, MX, NS, SRV, PTR) outside the zone need the final dot: `axiom4.net.`, otherwise they are relative to the zone. |
| **Hosts** | Static host names, like `/etc/hosts`: a name is answered with the IPv4/IPv6 address you set, whatever the real DNS says. Several addresses per name, TTL, note, enable/disable. |
| **DHCP** | Active (and, with *include ended*, expired) DHCPv4 and DHCPv6 leases — IPv4/IPv6 addresses (`IA_NA`, `IA_TA`) and delegated prefixes (`IA_PD`) — searchable by address, MAC/DUID or client host name, with a button to end any lease at once, plus a **DHCP settings** panel to configure DHCPv4, DHCPv6 and Router Advertisements from the GUI. |
| **Blacklist** | *Personal blocks* (domains you block by hand or allow as exceptions that win over the public lists, editable, with an on/off switch each and a master switch for all of them; a hint list of names that look like trackers) and *Public lists* (imported, read-only, searchable; a master on/off switch next to the title; each list shows its count and can be clicked to filter its domains; the query log names the list that blocked a name). Blocked domains and their subdomains answer NXDOMAIN. |
| **Query log** | Search and filters, grouping by domain (with subdomains), the full answer of every query, one-click blocking, a button to purge old entries. |
| **Geolocation** | Where DNS answers point: countries, networks, cities and a map (see below). |
| **Domain audit** | Public information about a domain: DNS, DNSSEC, mail (SPF/DMARC/DKIM/MTA-STS), RDAP, TLS, web headers, subdomains; every test has its own "Output". |
| **Statistics** | Queries over time (one bar per minute, hour or day, following the chosen period: 7 and 30 days are whole calendar days, today included), most requested domains and most active clients, query types, timings. |
| **Security** | The user's second factors: authenticator app and passkeys. |

The menu also has **Django admin ↗** (superusers only), which opens the admin: zones, records, static hosts, DHCP/DHCPv6 leases, blacklist (*Personal blocks* and *Public lists* sections), log, GeoIP cache and MFA factors.

The interface adapts to phones (portrait and landscape) and tablets: below 1100 px the sidebar becomes a top bar.
The Angular sources in `frontend/src/app/` have one folder per component (`zone-page/zone-page.ts` + `zone-page.html`), `services/` for injectable classes and `lib/` for plain helpers.
The API is described in OpenAPI (`/api/schema/`, docs at `/api/docs/`; staff only: open them after entering the Django admin from the GUI, or send the token) and the Angular client is generated from it: after any API change run `npm run api:gen` in `frontend/`.
The interface language is English.

## Configuration (`backend/.env`)

Every variable, with example values and comments, is in `backend/.env.example`. The main ones:

| Variable | Meaning |
|---|---|
| `SECRET_KEY` | Required and long (≥ 50 characters) with `DEBUG=false`: the server will not start with a weak key. Generate one: `python -c "from django.core.management.utils import get_random_secret_key as g; print(g())"`. It signs sessions and sign-in tickets: if it is known, the admin can be forged. |
| `DEBUG`, `ALLOWED_HOSTS` | `DEBUG=false` and explicit hosts in production. |
| `SESSION_MAX_AGE` | Seconds a sign-in lasts at most (API token and Django admin session), 7200 = 2 hours, absolute. A new sign-in ends the user's older sessions. |
| `DATABASE_URL` | Empty = SQLite; otherwise `postgres://…` or `mysql://…`. |
| `UPSTREAM_DNS`, `QUERY_LOG_DAYS`, `DEFAULT_ZONE` | External resolver(s), days of log to keep, zone opened by default. |
| `LOGIN_ENCRYPTION` | `off` / `optional` / `required` (see "Encrypted sign-in"). |
| `MFA_REQUIRED`, `MFA_ISSUER`, `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGINS` | Second factor and passkeys. |
| `GUI_URL` | Where `/admin/login/` sends people (the GUI). |
| `SUSPICIOUS_MODE`, `SUSPICIOUS_ALLOW` (+ thresholds) | Suspicious queries. |
| `DNS_AUTHORITATIVE` | `true` (default): a name or record type missing from an internal zone gets NXDOMAIN/NODATA. `false`: it is forwarded to the upstream (a zone that overrides only some names of a real domain). |
| `DNS_ALLOW_QUERY` | Who may use the resolver (CIDRs; default the private, loopback and link-local networks): everybody else gets `REFUSED`, so a firewall mistake does not make it an open resolver. `*` = anyone. |
| `DNS_DNSSEC`, `DNS_RATE_LIMIT` | DNSSEC validation on upstream answers through the chain of trust from the root trust anchors (`AD=1` only when every RRset is signed by keys that chain to the root; `SERVFAIL` on bogus; an unsigned delegation passes without `AD`; the absence of a DS is not proven with NSEC/NSEC3) and per-client query rate limiting (`REFUSED`). |
| `DNS_UPDATE_KEYS`, `DNS_UPDATE_ALLOW` | RFC 2136 dynamic DNS updates (`OPCODE=UPDATE`) must be signed with TSIG (RFC 8945): `DNS_UPDATE_KEYS` = `name:base64secret` (hmac-sha256 / hmac-sha512; `nsupdate -y hmac-sha256:name:secret`); the answer is signed too, a message is applied whole or not at all, and a replayed one is refused. No key = no updates. `DNS_UPDATE_ALLOW` (IPs/CIDRs) narrows down the senders further. Updates never come through DoH (only queries are passed on). |
| `TIME_ZONE` | Zone the Django admin shows times in (the GUI uses the browser's). MySQL/MariaDB then needs the time zone tables, see below. |
| `REDIS_URL`, `DNS_CACHE` (+ TTLs) | Cache. |
| `GEOIP_CITY_DB`, `GEOIP_ASN_DB`, `GEOIP_ONLINE_FALLBACK` | Geolocation. |
| `BEHIND_PROXY`, `CSRF_TRUSTED_ORIGINS` | Behind nginx with https. |

**MySQL/MariaDB and `TIME_ZONE`.** With a `TIME_ZONE` other than UTC the admin's date filters (e.g. GeoIP cache) fail with "Database returned an invalid datetime value" until the database has its time zone tables. Load them once: `mariadb-tzinfo-to-sql /usr/share/zoneinfo | sudo mariadb -u root mysql` (MySQL: `mysql_tzinfo_to_sql`). Check: `SELECT CONVERT_TZ('2026-11-08 12:00:00','UTC','Europe/Rome')` must not be `NULL`.

`python manage.py check --deploy` with `BEHIND_PROXY=true` reports nothing except HSTS for subdomains and preloading (choices that are hard to undo, not enabled).

## Encrypted sign-in (asymmetric keys)

The sign-in packet (user, password, time and a one-time code) is encrypted in the browser with the server's **public** key
(Curve25519, NaCl `crypto_box`); the server opens it with its **private** key and answers, always encrypted, only to that client.
**All the second-factor steps too** (ticket, codes, passkey data, the app secret) travel through the same encrypted channel, on `POST /api/mfa/encrypted/`.

The server makes a **new key pair at every start**, keeps it in memory only (no file, no `.env`) and publishes the public half at
`GET /api/login-key/`. The frontend downloads it before every step: no key to configure or rebuild.
If the server restarts between the download and the send, the frontend downloads the key again and retries by itself.

`LOGIN_ENCRYPTION`: `off` (sign-in and second factor in clear), `optional` (both), `required` (plain requests are refused; **recommended**).

Limits: the key lives in the memory of a single process, so run the server as one process (several workers would each have a different key).
The key is downloaded from an unauthenticated endpoint: it protects against passive eavesdropping, not against someone who can alter the responses (use HTTPS).

## Two-step sign-in (MFA) and the admin

After the password a second factor is required: a code from an authenticator app (TOTP) or a **passkey**. With `MFA_REQUIRED=true` whoever has none sets one up at the first sign-in; afterwards they manage them in the **Security** page (the last factor cannot be removed while MFA is mandatory). Five wrong codes lock attempts for five minutes; a code that was already used does not work twice.

**Deleting a zone** asks for the second factor again: after the usual confirmation a window asks for a fresh authenticator code or a passkey, with no user name or password (the user is already signed in). The server accepts the deletion only with a one-use proof (valid 2 minutes, for that zone only) that the factor was just checked (`X-MFA-Grant` header; the steps are `/api/mfa/stepup/…`, inside the encrypted channel when `LOGIN_ENCRYPTION` is on). A user with no second factor set up (possible only with `MFA_REQUIRED=false`) deletes with the normal confirmation. A code already used to sign in is refused: wait for the next one.

The same proof is asked for what amounts to losing a zone or its traces: **switching a zone off**, **Import with Replace**, a **bulk delete** of all the records of a zone or most of them (10 or more and over half), **purging the query log** (scope `log-purge`) and **opening the Django admin** (scope `admin`).

```sh
python manage.py mfa_reset <user>   # lost phone or key: the user starts the setup again
```

Passkeys: set `WEBAUTHN_RP_ID` (the GUI host, no port) and `WEBAUTHN_ORIGINS` (full addresses); they need https, except on `localhost`.

The **Django admin has no password sign-in of its own**: it is opened from the GUI with **Django admin ↗**, for superusers only. After password and second factor (all encrypted) the GUI asks the server for a one-use ticket valid for 60 seconds and posts it to `/admin/sso/`, which opens the session. `/admin/login/` sends people to the GUI (`GUI_URL`), and an admin session obtained any other way, or by a non-superuser, is closed. In production the GUI and `/admin` must be on the same address.

## Suspicious queries

The resolver checks names **before** forwarding them (internal zones are never touched). `SUSPICIOUS_MODE`: `off`, `log` (flag them in the log but forward them) or `block` (NXDOMAIN). Rules:

- types `ANY`, `AXFR`, `IXFR`;
- a name over 120 characters or a label over 50;
- random-looking labels (high entropy: tunnelling, DGA);
- more than 40 distinct subdomains of the same domain, from the same client, within 60 s.

Thresholds are in `.env.example`. Add the legitimate main domains that get flagged (for example CDNs with hexadecimal names) to `SUSPICIOUS_ALLOW`. Start with `log`, check for false positives in the log, then switch to `block`.

## Blocklists

```sh
python manage.py import_blocklist                  # the lists of Blocklist > Public lists in the GUI, else BLOCKLISTS (default: StevenBlack, OISD small, 1Hosts Lite and HaGeZi: Ultimate, TIF, Popup Ads, Fake, native telemetry; about 1.3 million domains), merged
python manage.py import_blocklist [name=]<url|file> ...   # other lists: hosts format or one domain per line; the name labels the entries
python manage.py scan_trackers [--apply]       # heuristic: redirect + cookie (see below)
```

`import_blocklist` replaces the imported entries on every run (update it from cron, nightly is fine); a list that cannot be downloaded keeps its old entries while the others are updated; entries added by hand are left alone. Imported entries show in **Blacklist → Public lists** (searchable; lists are added, removed and synced there) and are deleted from the admin; they come back at the next import.

`scan_trackers` probes over HTTP (public IPs only, ports 80/443) the domains forwarded in the log and matches those that redirect to a different main domain **and** set persistent cookies, but only if the chain ends on something that is not an HTML page (a site such as `gmail.com` is not touched). It is cautious and finds few real trackers: without `--apply` it only lists them. For serious blocking use `import_blocklist`.

## Geolocation and map

The **Geolocation** page counts the queries of the chosen period whose answer had an IPv4/IPv6 address (blocked names, NXDOMAIN and answers without an address are left out, so the number is smaller than the total in **Statistics**, whose *Answers* panel shows the split) and shows country, network and, with a local database, cities on the map. Each query is counted once, in the country and network of the first address of its answer (the one the client connects to), so the countries add up to the total; *addresses* counts every address seen. After updating, `manage.py rebuild_stats` once recounts the hours already logged.
By default country and network come from DNS (Team Cymru) and are cached; for **cities** and to work **fully offline** use a local GeoIP database in MaxMind format (`.mmdb`):

- **DB-IP Lite** (CC BY 4.0, credit "IP Geolocation by DB-IP"; no account), published on GitHub by `sapics/ip-location-db`:
  ```sh
  mkdir -p backend/geoip-data && cd backend/geoip-data
  B=https://github.com/sapics/ip-location-db/releases/download/latest
  for f in dbip-asn.mmdb dbip-city-ipv4.mmdb dbip-city-ipv6.mmdb; do curl -fL --proto '=https' -o $f $B/$f; done
  ```
  (about 134 MB; the city database has one file for IPv4 and one for IPv6, listed separated by a comma). It is updated every month: run the `curl` commands again.
- or **GeoLite2** City and ASN (MaxMind, free account): https://dev.maxmind.com/geoip/geolite2-free-geolocation-data

```sh
# backend/.env  (absolute paths)
GEOIP_CITY_DB=/path/backend/geoip-data/dbip-city-ipv4.mmdb,/path/backend/geoip-data/dbip-city-ipv6.mmdb
GEOIP_ASN_DB=/path/backend/geoip-data/dbip-asn.mmdb      # optional: the network (AS) without asking DNS
GEOIP_ONLINE_FALLBACK=false                               # optional: no DNS queries for geolocation
```

**ASN gaps (optional, offline).** A `.mmdb` ASN database misses some networks (for example part of the Cloudflare IPv6 space). `manage.py import_asn` builds a second source from [ipverse/as-ip-blocks](https://github.com/ipverse/as-ip-blocks) (BGP prefixes announced by each ASN, CC0, updated daily): it downloads the 17 MB archive, writes a compact index to `ASN_INDEX` (default `backend/geoip-data/asn-index.bin`, 8 MB; empty = off) and the lookup uses it only for addresses the `.mmdb` does not know. Run it once, then nightly from cron; if a run fails the old index stays. The processes reopen the file by themselves. `ASN_IMPORT_URL` changes the source (URL or path of the `.tar.gz`).

The files are re-read by themselves when you replace them. Accuracy is that of the database: the city is an approximation (CDNs and cloud servers often show up in another city).

## Redis cache

```
REDIS_URL=redis://127.0.0.1:6379/0   # in backend/.env; empty = in-process memory cache
DNS_CACHE=true                       # upstream answers cached for their TTL
```

The DNS daemon remembers upstream answers (at most `DNS_CACHE_MAX_TTL`, 300 s; NXDOMAIN and empty answers `DNS_CACHE_NEG_TTL`, 60 s; errors never). The blacklist, suspicious-query checks and internal zones are applied **before** the cache. If Redis does not answer, the daemon asks the upstream directly.

**Persistent connections.** Each process keeps one pool of Redis connections (`REDIS_POOL_SIZE`, 20) that every thread shares; connections stay open and are reused (TCP keep-alive, a ping before reuse after 30 s idle, automatic reconnect after a Redis restart). `rundns` opens a few at start. Calls time out after 1 s, so a stuck Redis cannot stall DNS answers.

**Zones, records and blacklist in memory and Redis.** Zones, enabled records and blacklist answers are kept until the data changes, so most queries read no database at all (only the log write remains). Every change (GUI, admin, `import_blocklist`) raises a counter (`DataVersion`).
- **With `REDIS_URL`:** the counter, the data and the blacklist answers are also stored in Redis (`data:<n>`, `bl:<n>:<name>`). The daemon checks the counter at most every 0.2 s (one query used to read it several times), so a change shows **at once**, a restarted daemon starts warm without reading the database, and several daemons share one copy. If Redis is down the daemon falls back to the database.
- **Without Redis:** the daemon keeps the copy in its own memory and looks at the counter in the database once per `DNS_DATA_CHECK` seconds (1).

As a safety net a copy older than `DNS_DATA_TTL` seconds (300) is reloaded anyway, which covers changes made behind the app's back (raw SQL, a restored backup). Run `manage.py migrate` after updating: the counter is a new table.

**Static hosts.** A name in **Hosts** is answered with your address and never reaches the zones, the blacklist or the upstream: `A` queries get the IPv4 addresses, `AAAA` the IPv6 ones, and any other type (HTTPS, MX, …) an empty answer, so nothing real leaks through (like a hosts file). Matching is exact (no wildcards, no subdomains); put several rows for several addresses. The hosts are loaded with zones and records into the in-memory/Redis copy (`snap:<n>` in Redis) and every add, edit, enable/disable or delete raises the same change counter, so the daemon uses it at once (within `DNS_DATA_CHECK` seconds without Redis). A name with only an IPv6 row answers `A` with an empty answer. The Query log shows these answers as `local` / `static host`.

**Persistent database connections.** Connections to MySQL/MariaDB or PostgreSQL stay open and are reused (`DB_CONN_MAX_AGE`, 600 s, with a ping before reuse, so one the database dropped is replaced). The DNS daemon answers on a fixed set of worker threads (`DNS_WORKERS`, 16 per protocol) instead of a thread per query, and each worker keeps its connection: the workers are the pool, and `rundns` opens a few at start. The API does the same per gunicorn thread. Set the database's `max_connections` above `DNS_WORKERS * 2` plus the 8 gunicorn threads and a few for management commands. Queries beyond `DNS_WORKERS * 8` waiting are dropped (flood protection).

**Prefetch.** Each cached answer remembers when it expires. The TTL a client receives counts down, so it never keeps a record longer than the origin allowed. When a cached answer is asked for again with less than `DNS_PREFETCH_AT` (20%) of its TTL left, the daemon answers from the cache and renews it from the upstream in the background (`DNS_PREFETCH_WORKERS` threads, one renewal per name at a time, shared through Redis when it is used), so names that people keep asking for never wait for the upstream. Names nobody asks for again just expire. If every upstream is down the old entry is kept until it expires (and then the stale copy applies). `DNS_PREFETCH=false` turns it off.

**Query log in batches.** The daemon answers first and saves the log afterwards: rows wait in a queue and one thread writes them with a single INSERT every `DNS_LOG_FLUSH` seconds (1). The log therefore shows a query up to a second later, and a sudden crash can lose the last second of rows (a normal stop saves them). If the database cannot keep up, up to `DNS_LOG_QUEUE` rows (50000) wait and newer ones are dropped, so DNS answers never slow down. `DNS_LOG_FLUSH=0` writes each row before answering. Run `manage.py migrate` after updating (the log's `time` is now set when the query arrives).

**Searching the log by part of a name (PostgreSQL).** The *search* box (`q`) is a `LIKE '%text%'`, which without help reads every row of the period. On PostgreSQL `migrate` (0031) adds a trigram index (`qlog_name_trgm`, extension `pg_trgm`) that answers it from the index. The extension often needs a superuser: if the database user cannot create it, the migration says so and goes on without the index; then a superuser runs `CREATE EXTENSION pg_trgm;` and you run `manage.py migrate zones 0030 && manage.py migrate`. A plain log table gets the index `CONCURRENTLY` (writes go on); a partitioned one is locked against writes while it is built, so on a large log run the migration at a quiet time. MySQL/MariaDB and SQLite have no equivalent.

**Paging the log.** *Load more* asks for the rows after the last one shown (`before=<id>`, keyset) instead of an offset: a deep page reads only its own rows, and rows logged in the meantime no longer make the next page repeat the last rows of the previous one. `offset` still works for other clients.

**Statistics and geolocation counters.** The Statistics and Geolocation pages do not group the query log: hourly counters (`StatCount`: outcome, type, name, client, blocked names, answer kind; `GeoStat`: A/AAAA addresses per domain) are updated with every batch of log rows, so the pages read a few rows even on a large log in an external database. Windows over 2 hours (hours in UTC) start at the hour in which they begin; the per-minute view (up to 2 hours) reads the log. Purging the log purges the counters too. Run `manage.py migrate` and then `manage.py rebuild_stats` once to count the log already stored; run it again if the counters ever drift (a crash between saving the log and counting it can lose a few counts). The Statistics response is cached for 30 seconds.

**Partitioned log (MySQL/MariaDB, PostgreSQL).** `manage.py partition_querylog` (once) splits the query log into daily partitions by `time`: `rundns` creates the next 7 days every hour and drops the days older than `QUERY_LOG_DAYS` with `DROP PARTITION`, which is instant, instead of a huge `DELETE`; queries on a time window read only the partitions of those days. The primary key becomes `(id, time)` (MySQL needs the partition column in every unique key); Django still uses `id` alone. The command rebuilds the table and writes wait meanwhile: back up first and run it at a quiet time. Safe to run again. On PostgreSQL the table is replaced by a partitioned one in a single transaction (the old rows are copied, the id sequence continues, the indexes keep their names); its partitions are the tables `zones_querylog_pYYYYMMDD`, and there is no default partition, so if `rundns` is stopped for more than 7 days the log rows of the later days cannot be saved until it runs again. SQLite is not partitioned. After a Django migration that changes `QueryLog`, check that the key is still `(id, time)`.

**Upstream failover.** `UPSTREAM_DNS=192.168.1.254,1.1.1.1` tries the resolvers in order: after `DNS_UPSTREAM_TIMEOUT` seconds (2) without an answer, or a SERVFAIL, it asks the next. A resolver that did not answer at all is skipped for `DNS_UPSTREAM_DOWN` seconds (30), so a dead one does not slow every query. If **all** are down, an answer that expired up to `DNS_STALE_TTL` seconds ago (86400; 0 = never) is served from the cache with a TTL of at most 30 s; the Query log shows it as `stale cache (upstream down)`. A name never asked before gets SERVFAIL. With `REDIS_URL` set, the sign-in replay protection also uses Redis.

## Encrypted DNS (DDR / DNR, DoH, DoT) and DHCP

### Discovery of Designated Resolvers (RFC 9462, DDR) and DNR (RFC 9463)

`DNS_DDR` lists the encrypted endpoints of this resolver (space separated), for example:

```
DNS_DDR=dot:dns.example.lan@192.168.1.23,2001:db8::53 doh:dns.example.lan/dns-query{?dns}@192.168.1.23
```

- **DDR (`_dns.resolver.arpa` and `_dns.<adn>`):** when `DNS_DDR` is set, the DNS daemon answers `SVCB` queries for `_dns.resolver.arpa` (and for `_dns.<host>` when clients learn the resolver name via ADN-only DNR) with the ALPN (`dot` / `h2`), port, DoH path template and IPv4/IPv6 hints. Clients that support DDR (iOS/macOS, Windows 11, Android) upgrade from plain DNS automatically after verifying the TLS certificate for `<host>`.
- **DoH (`/dns-query`):** set `DNS_DOH=true` to serve RFC 8484 DNS over HTTPS (`GET ?dns=` and `POST application/dns-message`), forwarded over TCP to `DNS_DOH_BACKEND` (default `127.0.0.1:5353`).
- **DoT (port 853):** use the nginx stream proxy in `deploy/nginx/dns-dot.conf` in front of `127.0.0.1:5353`.
- **Who the client is (`DNS_PROXY_PROTOCOL`):** DoH and DoT queries reach the daemon from this machine, so their clients are all `127.0.0.1` in the log, the rate limit, the suspicious-query count and `DNS_ALLOW_QUERY`. With `DNS_PROXY_PROTOCOL=true` the daemon reads the real address from a PROXY protocol line: add `proxy_protocol on;` to `dns-dot.conf` (both or neither, or DoT stops working) and keep `X-Real-IP` in the `/dns-query` location with `BEHIND_PROXY=true`. Only connections from this machine are believed.
- **Verification (`check_ddr`):** `python manage.py check_ddr` sends a real DNS query to every endpoint in `DNS_DDR` over a verified TLS connection (checking certificate validity and SAN) and exits non-zero if any endpoint fails.
- **DNR options (`dnr_options`):** `python manage.py dnr_options` (or `--format dnsmasq` / `--format kea`) encodes `DNS_DDR` into DHCPv4 option 162, DHCPv6 option 144 and IPv6 Router Advertisement option 144 (RFC 9463) for external routers/DHCP servers; `manage.py rundhcp` sends them natively when `DHCP_DNR=true`.

### Built-in DHCPv4, DHCPv6 and Router Advertisements (`rundhcp`)

```sh
python manage.py rundhcp    # off by default: turn DHCP (and optional DHCPv6, Router Advertisements) on in the GUI, DHCP > DHCP settings
```

- **DHCPv4 (RFC 2131/2132/3046/3118/3203/3396/3397/3442/4388/4702/6842):** address pool (`DHCP_RANGE`), reservations by MAC (GUI with CSV import/export, or `DHCP_RESERVATIONS`), several interfaces (`DHCP_INTERFACE="bridge0 virbr2"` shares one network and pool), more local networks and relay agent scopes (`DHCP_SUBNETS`, option 82 echoed; a local one adds `interface` and `server`, e.g. `[{"interface": "virbr1", "server": "192.168.100.1", "network": "192.168.100.0/24", "range": "192.168.100.10-192.168.100.99", "router": "192.168.100.1"}]`), Leasequery (RFC 4388, only from `DHCP_LEASEQUERY`), authenticated `FORCERENEW` (RFC 3203 / RFC 3118 HMAC-MD5 per-client Reconfigure Key, option 90), standby failover delay (`DHCP_FAILOVER_SECS`), NTP (42), domain search list (119), classless static routes (121), MTU (26), PXE boot (66/67), DNR (162), direct hardware unicast (`DHCP_UNICAST`), and address conflict probing (`DHCP_PROBE`: ARP Who-Has on `DHCP_INTERFACE` when `CAP_NET_RAW` is available, falling back to ICMP echo).
- **DHCPv6 (RFC 8415/3633/3736/5007) & IPv6 RA (RFC 4861/8106):** stateful address assignment (`DHCP6_POOL`, `IA_NA` and temporary `IA_TA`), prefix delegation (`DHCP6_PD_POOL`, `IA_PD`, with optional kernel route installation via `DHCP6_PD_ROUTES=true`), Leasequery (RFC 5007, only from `DHCP_LEASEQUERY`), authenticated Reconfigure (RFC 8415 §20.4 HMAC-MD5 Reconfigure Key, option 11/20), server preference (`DHCP6_PREFERENCE`, option 7), or stateless DNS/DNR options, plus Router Advertisements (`DHCP_RA=true`) with RDNSS, DNSSL and DNR.
- **DNS integration (`DHCP_NAMES=true`):** the DNS daemon answers `<hostname>.<DHCP_DOMAIN>` and reverse `PTR` queries from active leases without allowing a DHCP client to override explicit records in your internal zones.
- **GUI (*DHCP* page):** open **DHCP** in the sidebar to inspect active leases and delegated prefixes, toggle **include ended** to see expired leases, search by IP, MAC/DUID or hostname, click **✕** to release a lease immediately, or click **DHCP settings** to edit and validate DHCPv4, DHCPv6 and Router Advertisement settings.

## Production deployment

The full, step-by-step guide is in **[INSTALL.md](../INSTALL.md)**: prerequisites, TLS, PostgreSQL or MySQL/MariaDB, Redis, nginx (HTTP/3), supervisor, port 53 without root, firewall, verification, client setup, backup, hardening, updates and troubleshooting.

Summary: gunicorn (**one worker only**, the sign-in key lives in process memory) behind nginx, `manage.py rundns` as a second supervisor program, `DEBUG=false`, a long `SECRET_KEY`, `BEHIND_PROXY=true`, `DATABASE_URL` and `REDIS_URL` set, then `migrate` and `collectstatic`. The virtual host is `deploy/nginx/dns.example.lan`.

## Tests

Run `python manage.py test zones` and `ruff check .` in `backend/`, `npm test` in `frontend/` (the pure helpers). Backend tests: (resolver: CNAME chasing, NXDOMAIN/NODATA/SOA, `DNS_AUTHORITATIVE`). The rest was tried by hand (Django test client, `curl`, headless Chrome, also with a virtual authenticator for passkeys and phone and tablet emulation).

## Licence

Code released under the **BSD 3-Clause** licence (see [LICENSE](../LICENSE)). The libraries used keep their own licences. The DB-IP GeoIP databases, downloaded separately, are under CC BY 4.0 (credit "IP Geolocation by DB-IP") and are not part of the repository.
