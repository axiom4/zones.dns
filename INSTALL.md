# Installing Zones.dns in production

Complete guide for a server install: PostgreSQL or MySQL/MariaDB, Redis, nginx, supervisor. Commands are for Debian/Ubuntu; for Fedora see [Fedora](#fedora) at the end, for other systems adjust package names and paths. For a development setup see the README.

## 1. Before you start

**Server.** One Linux host (physical, VM or container) with a fixed IP address, root/sudo access, and these packages:

| Need | Notes |
|---|---|
| Python 3.12 or newer, `venv`, `pip` | Django 6.1 needs a recent Python (check the [Django docs](https://docs.djangoproject.com/en/6.1/faq/install/)). |
| nginx ≥ 1.25 with `http_v3` | Only for HTTP/3; older nginx works if you remove the `quic`/`http3` lines from the virtual host. Check: `nginx -V 2>&1 \| grep http_v3`. |
| PostgreSQL **or** MariaDB/MySQL | Local or on another host. SQLite works but is for development only. |
| Redis | Upstream DNS cache, sign-in replay and lockout counters. Optional, but recommended: without it each process keeps its own cache in memory (up to 100,000 entries, the DNS daemon's can take a few hundred MB) and the lockout counters are per gunicorn worker. |
| systemd (or supervisor) | Keeps the API and the daemons running. |
| Node.js + npm | Only to build the GUI; can be another machine. Use a Node version supported by Angular 22. |

**Decide first:**

- the **host name** of the GUI (for example `dns.example.com`): it goes in `ALLOWED_HOSTS`, `CSRF_TRUSTED_ORIGINS`, `GUI_URL`, `WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGINS`, the TLS certificate and the nginx `server_name`. Passkeys are bound to this name: changing it later invalidates them;
- the **IP address** the DNS daemon will listen on, and which networks may query it;
- the **upstream resolvers** (`UPSTREAM_DNS`, default `1.1.1.1`): list at least two, comma separated, so the network keeps resolving when one is down.

Both gunicorn and `rundns` are single instances: the sign-in key lives in the memory of one process (see "Encrypted sign-in" in [docs/REFERENCE.md](docs/REFERENCE.md)), and `rundns` also purges the old log once an hour.

Paths below: code in `/opt/dns/app`, virtualenv `/opt/dns/.venv`, user `dns`, host `dns.example.com`, server IP `192.0.2.10`.

## 2. TLS certificate and key

https is required (passkeys and secure cookies do not work over plain http). nginx needs two files, named in the virtual host (`deploy/nginx/dns.example.lan`, lines `ssl_certificate` and `ssl_certificate_key`):

| File | Content | Permissions |
|---|---|---|
| `/etc/ssl/certs/dns.example.com.pem` | certificate (with the intermediate certificates, if any) | `644`, root |
| `/etc/ssl/private/dns.example.com.key` | **private key**: never copy it elsewhere, never commit it | `600`, root |

Edit both paths in the virtual host if you keep the files somewhere else. nginx reads them as root at start, so the `dns` user does not need access. Pick **A** or **B**.

### A. Public name: Let's Encrypt

```sh
sudo apt install certbot
sudo mkdir -p /var/www/html
sudo certbot certonly --webroot -w /var/www/html -d dns.example.com --deploy-hook "systemctl reload nginx"
```

The name must resolve to this server and port 80 must be reachable from the internet (use `--standalone` instead of `--webroot` if nginx is not serving the site yet, with port 80 free). Certbot writes the files to `/etc/letsencrypt/live/dns.example.com/`: set in the virtual host

```
ssl_certificate     /etc/letsencrypt/live/dns.example.com/fullchain.pem;
ssl_certificate_key /etc/letsencrypt/live/dns.example.com/privkey.pem;
```

Certbot renews by itself (systemd timer); check with `sudo certbot renew --dry-run`.

### B. Internal name (`.lan`, `.home.arpa`, private IPs): your own CA

A public CA cannot issue certificates for these names. Create a small CA once, then a server certificate signed by it (run on a safe machine; the server only receives the certificate and its key):

```sh
mkdir tls && cd tls
# 1. the CA (10 years). ca.key is the most sensitive file: keep it offline, not on the server.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -keyout ca.key -out ca.pem -subj "/CN=Zones.dns internal CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2. the server key and request: use the exact host name people type in the browser
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout server.key -out server.csr -subj "/CN=dns.example.com"

# 3. sign it. subjectAltName is mandatory: browsers ignore the CN. Add every name/IP you use.
printf "subjectAltName=DNS:dns.example.com,IP:192.0.2.10\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n" > san.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 397 -extfile san.ext -out server.pem

openssl verify -CAfile ca.pem server.pem        # server.pem: OK
```

Install on the server:

```sh
sudo install -m 644 -o root server.pem /etc/ssl/certs/dns.example.com.pem
sudo install -m 600 -o root server.key /etc/ssl/private/dns.example.com.key
shred -u server.key server.csr                   # remove the copies you do not need
```

Renew before it expires (397 days is the longest browsers accept): repeat steps 2–3 and the install commands, then `sudo systemctl reload nginx`. Check the expiry: `openssl x509 -in /etc/ssl/certs/dns.example.com.pem -noout -enddate`.

**Trust the CA on every client** (`ca.pem` only, never `ca.key`), otherwise browsers refuse the site and passkeys do not work:

- Debian/Ubuntu: `sudo cp ca.pem /usr/local/share/ca-certificates/zones-ca.crt && sudo update-ca-certificates`
- macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem`
- Windows (administrator): `certutil -addstore -f Root ca.pem`
- Firefox has its own store (Settings → Certificates → Authorities → Import); iOS and Android: install the file as a profile/certificate and enable full trust.

### Check the result

```sh
sudo openssl x509 -in /etc/ssl/certs/dns.example.com.pem -noout -subject -enddate -ext subjectAltName
sudo nginx -t && sudo systemctl reload nginx
openssl s_client -connect dns.example.com:443 -servername dns.example.com </dev/null 2>/dev/null | grep "Verify return"
```

The last line must say `Verify return code: 0 (ok)` (add `-CAfile ca.pem` when using your own CA).

### Optional: signing the Apple profile (`PROFILE_SIGN_CERT` / `PROFILE_SIGN_KEY`)

gunicorn runs as `dns` and must never read the nginx key above. For a signed `/proxy.mobileconfig` use a copy of the certificate and key that only `dns` owns (renew it with the same `--deploy-hook`, e.g. a script that copies and `chown`s them), and point `PROFILE_SIGN_CERT` / `PROFILE_SIGN_KEY` in `.env` at it:

```sh
sudo install -d -o dns -g dns -m 700 /opt/dns/sign
sudo install -o dns -g dns -m 644 /etc/letsencrypt/live/dns.example.com/fullchain.pem /opt/dns/sign/fullchain.pem
sudo install -o dns -g dns -m 600 /etc/letsencrypt/live/dns.example.com/privkey.pem /opt/dns/sign/privkey.pem
```

Better still, issue a separate certificate for signing, so that a leak of this key does not expose the web server's. Leave both empty for an unsigned profile.

## 3. System user and code

```sh
sudo useradd --system --create-home --home-dir /opt/dns --shell /usr/sbin/nologin dns
sudo -u dns git clone https://github.com/axiom4/zones.dns.git /opt/dns/app            # a release archive in release/ may be older than the repository: regenerate it before use
sudo -u dns python3 -m venv /opt/dns/.venv
sudo -u dns /opt/dns/.venv/bin/pip install -r /opt/dns/app/backend/requirements.txt gunicorn   # gunicorn is not pinned in requirements.txt: pin the version you tested
```

## 4. Database

Pick one, create the database and a dedicated user, install the matching Python driver (neither is in `requirements.txt`) and set `DATABASE_URL`.

**PostgreSQL**

```sh
sudo apt install postgresql libpq-dev
sudo -u postgres psql <<'SQL'
CREATE USER dns WITH PASSWORD 'change-me';
CREATE DATABASE dns OWNER dns ENCODING 'UTF8';
SQL
sudo -u dns /opt/dns/.venv/bin/pip install "psycopg[binary]"
```
```
DATABASE_URL=postgres://dns:change-me@127.0.0.1:5432/dns
```

**MySQL / MariaDB**

```sh
sudo apt install mariadb-server libmariadb-dev pkg-config build-essential     # MySQL: default-libmysqlclient-dev
sudo mysql <<'SQL'
CREATE DATABASE dns CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'dns'@'127.0.0.1' IDENTIFIED BY 'change-me';
GRANT ALL PRIVILEGES ON dns.* TO 'dns'@'127.0.0.1';
SQL
sudo -u dns /opt/dns/.venv/bin/pip install mysqlclient
```
```
DATABASE_URL=mysql://dns:change-me@127.0.0.1:3306/dns
```
With a `TIME_ZONE` other than UTC, load the time zone tables once, or the admin's date filters fail ("Database returned an invalid datetime value"):
```
mariadb-tzinfo-to-sql /usr/share/zoneinfo | sudo mariadb -u root mysql     # MySQL: mysql_tzinfo_to_sql
```

Percent-encode special characters in the password inside the URL (`@` → `%40`, `/` → `%2F`, `:` → `%3A`). Keep the database on `127.0.0.1` or a private network; if it is on another host, use TLS and allow only the app server. Supported database versions are those of Django 6.1 ([docs](https://docs.djangoproject.com/en/6.1/ref/databases/)). Back it up (`pg_dump` / `mariadb-dump`): zones, records, users and second factors live only there.

## 5. Redis

```sh
sudo apt install redis-server
```
In `/etc/redis/redis.conf`:
```
bind 127.0.0.1 ::1
requirepass change-me
maxmemory 256mb
maxmemory-policy volatile-lru
```
```sh
sudo systemctl restart redis-server
```
```
REDIS_URL=redis://:change-me@127.0.0.1:6379/0
```
Redis holds the upstream DNS cache and the sign-in replay and lockout counters. Never expose it to the network. `volatile-lru` evicts only keys that expire (cache entries, lockout counters and tickets all do, so under real memory pressure a counter can still go: give it enough memory); the change counter `data:ver` has no expiry and is never evicted. If Redis is down, the daemon asks the upstream directly. Without `REDIS_URL` every process uses its own memory cache of at most 100,000 entries.

## 6. Configuration

`/opt/dns/app/backend/.env` (start from `.env.example`; `chmod 600`, owner `dns`):

```
SECRET_KEY=<at least 50 random characters>
DEBUG=false
ALLOWED_HOSTS=dns.example.com
DATABASE_URL=...                      # step 4
REDIS_URL=...                         # step 5
BEHIND_PROXY=true                     # https, HSTS, secure cookies
CSRF_TRUSTED_ORIGINS=https://dns.example.com
GUI_URL=https://dns.example.com/
WEBAUTHN_RP_ID=dns.example.com
WEBAUTHN_ORIGINS=https://dns.example.com
LOGIN_ENCRYPTION=required
MFA_REQUIRED=true
```

Then, once and after every update:

```sh
cd /opt/dns/app/backend
sudo -u dns ../../.venv/bin/python manage.py migrate
sudo -u dns ../../.venv/bin/python manage.py collectstatic --noinput
sudo -u dns ../../.venv/bin/python manage.py check --deploy
sudo -u dns ../../.venv/bin/python manage.py createsuperuser        # first install only
```

## 7. Frontend build and nginx

```sh
cd /opt/dns/app/frontend && npm ci && npx ng build        # -> dist/frontend/browser
sudo mkdir -p /var/www/dns
sudo rsync -a --delete dist/frontend/browser/ /var/www/dns/frontend/
sudo rsync -a --delete ../backend/staticfiles/ /var/www/dns/static/
sudo cp ../deploy/nginx/dns.example.lan /etc/nginx/sites-available/dns.example.com    # edit server_name (twice) and ssl_* paths
sudo ln -s /etc/nginx/sites-available/dns.example.com /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

The virtual host (`deploy/nginx/dns.example.lan`, steps in the comments at the top) gives you:

- the static GUI with a fallback for the Angular routes; `/api/` and `/admin/` to gunicorn; `/static/` for the admin;
- https with HSTS, **HTTP/3 (QUIC)**, HTTP/2 and HTTP/1.1 on the same port (needs nginx ≥ 1.25 with `http_v3` and UDP port 443 open);
- request limits on sign-in and second factor; long caching only for hashed files.

The Node build can be done on another machine: only the `dist/frontend/browser` folder is needed on the server.

## 8. Run the daemons: systemd or supervisor

Both work; the daemons are the same four programs (`gunicorn`, `rundns`, `rundhcp`, `runproxy`). Pick one, never both on the same host (each daemon would be started twice and fail to bind its port).

| | A. systemd (recommended) | B. supervisor |
|---|---|---|
| Needs | nothing: it is already on the host | the `supervisor` package |
| Port 53, DHCP | `AmbientCapabilities` per unit: no file capability, no root | `setcap` on a private copy of the venv Python, again after every Python upgrade; every process that runs that Python has the capability |
| Isolation | sandbox per unit (`ProtectSystem=strict`, `NoNewPrivileges`, `RestrictAddressFamilies`...) | none: the processes run as user `dns` |
| Order and restarts | after PostgreSQL / Redis, `Restart=on-failure`, stop timeout | `autorestart`, no dependency on the database starting first |
| Logs | `journalctl -u dns-daemon` | files in `/var/log/supervisor/`, `supervisorctl tail` |
| Open files | `LimitNOFILE=65536` in the unit | `minfds=65536` in `supervisord.conf` |
| Choose it when | any normal Linux server | no systemd (containers, some appliances), or supervisor already runs your other applications |

### A. systemd (recommended)

Hardened units are in `deploy/systemd/`: `dns-web` (gunicorn), `dns-daemon` (`rundns` on port 53), `dns-dhcp` (`rundhcp`) and `dns-proxy` (`runproxy`). Each runs as `dns` with `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `RestrictAddressFamilies`, and writes only under `/opt/dns/app/backend` (SQLite files, `geoip-data`). They read `backend/.env` themselves (Django loads it from the working directory), so there is no `EnvironmentFile`.

Port 53 and the DHCP ports need no `setcap` and no root: the units grant `AmbientCapabilities=CAP_NET_BIND_SERVICE` (`dns-dhcp` also `CAP_NET_RAW`, for `DHCP_UNICAST`, `DHCP_RA`, the ARP probe and `ping`). The web and proxy units have no capabilities.

```sh
sudo cp /opt/dns/app/deploy/systemd/dns-*.service /etc/systemd/system/
# edit paths and `--address` (see the warning below about 0.0.0.0) if yours differ
sudo systemctl daemon-reload
sudo systemctl enable --now dns-web dns-daemon
sudo systemctl enable --now dns-dhcp     # only when DHCP is set up (below)
sudo systemctl enable --now dns-proxy    # only when the proxy is set up (below)
systemctl status 'dns-*'
journalctl -u dns-daemon -f              # logs are in the journal
```

If an earlier install ran `setcap` on the venv Python, undo it (`sudo setcap -r /opt/dns/.venv/bin/python`, and on the system interpreter `sudo setcap -r "$(readlink -f /usr/bin/python3)"`); the private copy of the interpreter is not needed any more.

Alternative: run `rundns` on `5353` and redirect port 53 to it with nftables or iptables.

**Moving an installation from supervisor to systemd** (a few seconds without DNS and DHCP; keep the supervisor files until it works):
```sh
sudo cp /opt/dns/app/deploy/systemd/dns-*.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/dns-*.service        # no output = fine
sudo supervisorctl stop 'dns:*'
sudo setcap -r /opt/dns/.venv/bin/python                              # the units use ambient capabilities instead
sudo systemctl enable --now dns-daemon dns-web dns-dhcp dns-proxy     # only the ones you ran
dig +short example.com @127.0.0.1 && systemctl is-active 'dns-*'
```
If something does not start: `sudo systemctl stop 'dns-*'`, `sudo setcap cap_net_bind_service,cap_net_raw=ep /opt/dns/.venv/bin/python`, `sudo supervisorctl start 'dns:*'`. When it works: `sudo systemctl disable --now supervisor` and rename `/etc/supervisor/conf.d/dns.conf` (a supervisor that starts again at boot would run every daemon twice). The units set `LimitNOFILE=65536`, so `minfds` is no longer needed. Unit files do not accept a comment at the end of a line: put it on a line of its own.

### B. supervisor

Use it if you cannot use systemd or already run supervisor. Capabilities then come from `setcap` on a private copy of the venv Python (see below), which is weaker than the systemd units.

```sh
sudo apt install supervisor
```

`/etc/supervisor/conf.d/dns.conf` (on RHEL-like systems: `/etc/supervisord.d/dns.ini`):

```ini
[program:dns-api]
directory=/opt/dns/app/backend
command=/opt/dns/.venv/bin/gunicorn dnsadmin.wsgi -b 127.0.0.1:8000 --workers 1 --threads 8 --access-logfile -
user=dns
autostart=true
autorestart=true
stopasgroup=true
stdout_logfile=/var/log/supervisor/dns-api.log
stderr_logfile=/var/log/supervisor/dns-api.err.log

[program:dns-daemon]
directory=/opt/dns/app/backend
command=/opt/dns/.venv/bin/python manage.py rundns --address 0.0.0.0 --port 53
user=dns
autostart=true
autorestart=true
stopasgroup=true
stdout_logfile=/var/log/supervisor/dns-daemon.log
stderr_logfile=/var/log/supervisor/dns-daemon.err.log

[group:dns]
programs=dns-api,dns-daemon
```

```sh
sudo supervisorctl reread && sudo supervisorctl update
sudo supervisorctl status
sudo supervisorctl tail -f dns:dns-daemon stderr        # logs; restart one: sudo supervisorctl restart dns:dns-daemon
```

For the tuning of section "Tuning": in `[supervisord]` of `/etc/supervisor/supervisord.conf` add `minfds=65536` (soft limit of open files for the children, the default 1024 is too low for the daemon), and in the `dns-daemon` program `startsecs=5` and `stopwaitsecs=20`. The DHCP server and the proxy are programs of the same file, see their sections below.

For low ports without root under supervisor, give the venv a private copy of Python (never the system interpreter: a capability there belongs to every user) and set the capability on it, again after a Python upgrade:

```sh
sudo cp --remove-destination "$(readlink -f /opt/dns/.venv/bin/python)" /opt/dns/.venv/bin/python
sudo chown root:dns /opt/dns/.venv/bin/python && sudo chmod 750 /opt/dns/.venv/bin/python
sudo setcap 'cap_net_bind_service,cap_net_raw=+ep' /opt/dns/.venv/bin/python   # cap_net_raw only for rundhcp with DHCP_UNICAST / DHCP_RA
```

**Is it running?** `rundns`, `rundhcp` and `runproxy` each write a heartbeat to the database every 30 s (`Setting` row `heartbeat:dns`, `heartbeat:dhcp`, `heartbeat:proxy`: time, process id, version; no Redis needed). `GET /api/status/` says for each one whether it is turned on in the settings and whether it was heard from in the last 90 s. In the GUI the LED of the top bar is off and says so when `rundns` is not running; the *DHCP* and *Proxy* pages have a status line (LED and words: running, not running with the command to start, or off in the settings). A daemon that cannot write its heartbeat (database away) keeps serving and says so on stderr.

**Address already in use.** On Ubuntu `systemd-resolved` listens on `127.0.0.53:53`. Bind `rundns` to the server's own address (`--address 192.0.2.10`) or disable the stub (`DNSStubListener=no` in `/etc/systemd/resolved.conf`). Do not leave `--address 0.0.0.0` on a server that is reachable from the internet: an open resolver is abused for DDoS amplification. Firewall port 53 to your own networks.

### Optional: DHCP, DHCPv6 and Router Advertisements

`rundhcp` is a DHCP server for your network, set in the GUI (**DHCP > DHCP settings**, saved in the database, nothing in `.env`; everything is off by default). It can run DHCPv4 (an address range, fixed addresses by MAC, router, DNS servers, domain, NTP, routes, PXE, relay agents), DHCPv6 (addresses, delegated prefixes, or only the DNS information), and IPv6 Router Advertisements with the DNS servers. With `DNS_DDR` set it tells clients about your encrypted resolvers (RFC 9463). The leases are in the database (GUI page *DHCP*, Django admin).

**Turn off the DHCP server of your router first: two DHCP servers on one network hand out conflicting addresses.** Then, in *DHCP settings*, turn DHCP on and set `DHCP_SERVER` (the address of this host), `DHCP_RANGE` and, on a host with several interfaces, `DHCP_INTERFACE`. While DHCP is off `rundhcp` just waits; a change in the GUI applies within 2 seconds. `DHCP6=true` and `DHCP_RA=true` need `DHCP_INTERFACE`. Run `manage.py migrate` first (tables of leases).

It binds UDP ports 67 and 547: `dns-dhcp.service` grants the capability (supervisor: the `setcap` of step 8). `DHCP_UNICAST` and `DHCP_RA` also need `CAP_NET_RAW`, and `DHCP_PROBE` needs the `ping` program (package `iputils-ping`):

systemd: `sudo systemctl enable --now dns-dhcp`. Supervisor: add to the supervisor file and start it:

```ini
[program:dns-dhcp]
directory=/opt/dns/app/backend
command=/opt/dns/.venv/bin/python manage.py rundhcp
user=dns
autostart=false
autorestart=true
stdout_logfile=/var/log/supervisor/dns-dhcp.log
stderr_logfile=/var/log/supervisor/dns-dhcp.err.log
```

```sh
sudo supervisorctl reread && sudo supervisorctl update && sudo supervisorctl start dns-dhcp
```

Test with one client (`sudo dhclient -v`, or reconnecting a phone) before moving the whole network. Open the **DHCP** page in the GUI to check that the lease appears with its IP/prefix, MAC or DUID, client host name and expiry time (tick **include ended** to see expired leases, or click **✕** to end a lease). With `DHCP_NAMES=true` and `DHCP_DOMAIN=lan`, check forward and reverse resolution with `dig @192.0.2.10 <hostname>.lan` and `dig @192.0.2.10 -x <leased-ip>`. Router Advertisements: this host announces itself as *not* a default router (`DHCP_RA_ROUTER_LIFETIME=0`), so your real router keeps that role.

Settings that send the clients' traffic elsewhere ask for the second factor when changed (step-up scope `dhcp-change`): gateway, DNS servers (IPv4 and IPv6), NTP, search domains, routes, PXE boot server and file, relayed subnets (`DHCP_SUBNETS`), the RA router lifetime and *Leasequery from*.

**Relay agents and Leasequery.** A relay agent (router or switch that forwards DHCP from another network, `DHCP_SUBNETS`) may ask this server who holds an address (Leasequery, RFC 4388 / RFC 5007). It is answered only to the addresses or networks in *DHCP settings > Leasequery from* (`DHCP_LEASEQUERY`, IPv4 and IPv6, separated by spaces or commas, e.g. `192.168.10.1 2001:db8:10::1`). Empty, the default, means nobody: on a home network with no relay leave it empty. Handing out addresses does not depend on it. DHCPv6 Leasequery must be sent straight to the server, not inside a Relay-forward.

### Optional: HTTP/HTTPS Ad-blocking & Popup-blocking Proxy (`runproxy`)

`runproxy` is an HTTP and HTTPS forward proxy integrated with the Zones.dns Blacklist (Personal blocks and Public lists), configurable in the GUI under **Proxy** (own section: Settings and Logs; the WPAD announcement is there too):

- **DHCP WPAD auto-assignment (`DHCP_WPAD=true`):** DHCPv4 automatically sends Option 252 (`http://<DHCP_SERVER>:<PROXY_PORT>/wpad.dat`) and the DNS daemon answers `wpad.<DHCP_DOMAIN>` with `DHCP_SERVER`. Clients with automatic proxy discovery enabled configure themselves without manual setup.
- **HTTP & HTTPS filtering:**
  - Blocks all domains in the Blacklist (both HTTP requests and HTTPS `CONNECT` tunnels), plus ad and popup URL patterns.
  - Filters HTML pages (`PROXY_BLOCK_ADS=true`, `PROXY_BLOCK_POPUPS=true`) by stripping ad/popup `<script>` and `<iframe>` tags, injecting cosmetic CSS rules (`##selector`), and injecting an early `window.open` / click-hijack popup blocker.
  - **HTTPS modes:** With `PROXY_HTTPS_MITM=false` (default), HTTPS connections use standard `CONNECT` and block ad/popup domains without needing any certificate on clients. With `PROXY_HTTPS_MITM=true`, the proxy intercepts HTTPS traffic using a local Proxy Root CA (downloadable from **DHCP > Proxy** or `http://<server>:8080/ca.crt` / `/proxy-ca.crt`) to filter HTML and block popups inside HTTPS pages as well.
  - **External ad-block lists:** in *Proxy > Settings* add lists as `name=https://…` (e.g. `easylist=https://easylist.to/easylist/easylist.txt`). `manage.py import_blocklist` downloads them together with the blacklists (cron), `runproxy` also every day, and *Sync now* does it at once. Only domain rules, exceptions and element-hiding rules are applied; the rules live in the database, so a list that cannot be downloaded keeps its last good copy.

`runproxy` starts `PROXY_WORKERS` processes (default: the number of cores, at most 4) that share the port, so a busy proxy uses more than one core; a connection stays on one process. The first one also does the hourly work and the heartbeat. `PROXY_WORKERS=1` runs a single process. Each process keeps 3 database connections, and the limit of connections per client (`PER_CLIENT_MAX`) is counted per process.

systemd: `sudo systemctl enable --now dns-proxy` (set `PROXY_ADDRESS=<LAN IP>` in `.env`, or add `--address <LAN IP>` to `ExecStart` in the unit). Supervisor: add to `/etc/supervisor/conf.d/dns.conf`:

```ini
[program:dns-proxy]
directory=/opt/dns/app/backend
command=/opt/dns/.venv/bin/python manage.py runproxy
user=dns
autostart=false
autorestart=true
stdout_logfile=/var/log/supervisor/dns-proxy.log
stderr_logfile=/var/log/supervisor/dns-proxy.err.log
```

```sh
sudo supervisorctl reread && sudo supervisorctl update && sudo supervisorctl start dns-proxy
```

**Allow a site** from *Logs > Proxy requests*: *Allow* adds the exception where the site is blocked now. Blocked by the DNS blacklist (a personal block, a public list or a pattern): a personal allow entry, which lets it through DNS and the proxy. Blocked by a proxy rule (ad or popup address, your own rules, an ad-block list): an `@@site` line in *Your own rules*, which also keeps the site out of HTTPS inspection. Each blocked row says which layer blocked it; *Undo* takes back exactly what was added. *Bypass*, on a blocked row, adds only the `@@site` line, whatever blocks it: the proxy passes the site untouched (no blocking, no HTTPS inspection) while DNS stays as it is; use it for an app that breaks on the proxy's stand-in answers (Photoshop's crash reporter on `crs.cr.adobe.com`).

**Set up a phone with the camera.** *Proxy > Settings > Set up a device* shows a QR code of the Apple profile (`/proxy.mobileconfig`) and of the Root CA (`/proxy-ca.crt`), with the address as text and *Copy*. Both are served without signing in, over https only (plain http is redirected to `GUI_URL`): the code holds the page's own address when it is open over https, else `GUI_URL`.

## 9. Firewall

Open `80/tcp`, `443/tcp`, `443/udp` (HTTP/3) and `53/udp` + `53/tcp` (only for your clients). With the proxy (`runproxy`) open `8080/tcp` for the LAN only, and start it with `--address <LAN IP>` rather than all interfaces. With DoT (`deploy/nginx/dns-dot.conf`) open `853/tcp`, and with the DHCP server `67/udp` + `547/udp`, again for the LAN only. DoH (`/dns-query`) has no login: keep the `allow`/`deny` list of its nginx location to your networks. Keep `8000`, the database and Redis closed to the outside. The daemon also refuses the clients outside `DNS_ALLOW_QUERY` (private networks by default): if your clients use public addresses (IPv6 global addresses, a VPS), list their networks there.

## 10. Verify the installation

```sh
systemctl is-active dns-web dns-daemon                      # active active  (supervisor: supervisorctl status)
curl -sI https://dns.example.com/ | head -1                 # HTTP/2 200
curl -s https://dns.example.com/api/login-key/               # {"key": "..."}  (public key, new after each API restart)
dig @192.0.2.10 example.com                                 # forwarded upstream: NOERROR
dig @192.0.2.10 www.corp.lan                                # an internal zone you created: your record
sudo -u dns /opt/dns/.venv/bin/python /opt/dns/app/backend/manage.py check --deploy    # no warnings except HSTS subdomains/preload
sudo -u dns /opt/dns/.venv/bin/python /opt/dns/app/backend/manage.py check_ddr         # when DNS_DDR is set: verifies each DoT/DoH endpoint over TLS
```

Then open the GUI, sign in with the superuser and set up the second factor (authenticator app or passkey) when asked. Create a zone, query it with `dig`, and check the query shows in **Query log**.

## 11. Update

```sh
cd /opt/dns/app && sudo -u dns git pull
sudo -u dns /opt/dns/.venv/bin/pip install -r backend/requirements.txt
cd backend
sudo -u dns ../../.venv/bin/python manage.py migrate
sudo -u dns ../../.venv/bin/python manage.py rebuild_stats      # only when updating from a version without the hourly statistics counters
sudo -u dns ../../.venv/bin/python manage.py collectstatic --noinput
# rebuild the frontend and rsync it (step 7), then:
sudo systemctl restart dns-web dns-daemon   # and dns-dhcp / dns-proxy if used (supervisor: supervisorctl restart dns:*)
```

**Updating to the version with the session cookie:** the GUI no longer keeps the token in the browser's storage but in an HttpOnly cookie, so every user signs in again once after the update. Scripts that call the API keep sending `Authorization: Token <key>`.

**Updating to the version with the Leasequery list:** if relay agents use Leasequery, list them in *Leasequery from* (see *DHCP*): until then their Leasequery is not answered.

Restarting `dns-api` makes a new sign-in key: the GUI downloads it again by itself, so users are not disconnected, but a sign-in in progress is retried.

**Recurring jobs.** Everything the application needs on a schedule, in one place (details in section 14). As user `dns`, `sudo crontab -u dns -e`; paths are those of this guide:
```
15 3 * * *  cd /opt/dns/app/backend && ../../.venv/bin/python manage.py update_oui
30 3 * * *  cd /opt/dns/app/backend && ../../.venv/bin/python manage.py import_asn
0 4 * * *   cd /opt/dns/app/backend && ../../.venv/bin/python manage.py import_blocklist
```
| Job | When | What it does | Needed when |
|---|---|---|---|
| `update_oui` | nightly 03:15 | the MAC vendor table (maker of a network card) | always, a few seconds |
| `import_asn` | nightly 03:30 | the ASN index for the Traffic map | `ASN_INDEX` is set |
| `import_blocklist` | nightly 04:00 | the public blocklists and the ad-block lists of the proxy | public lists or `PROXY_RULE_LISTS` are used |
| `/etc/cron.d/dns-postgres-maintenance` | Sunday 05:15, 1st of the month 06:00 | PostgreSQL `vacuumdb --analyze` and `reindexdb --concurrently` of the blocklist table | PostgreSQL (`deploy/cron/`, see section 14) |

Not recurring: `rebuild_stats` (only if the statistics look wrong), `partition_querylog` (once), `scan_trackers` (by hand, docs/REFERENCE.md), `mfa_reset` (lost second factor). Keep the PostgreSQL job after the blocklist import (it is: 05:15 against 04:00).

The `.gitignore` excludes `.env`, the GeoIP databases, `staticfiles/` and the build folders.

## 12. Point the clients to the server

Nothing uses the server until clients ask it. Options: set the DNS server in your DHCP (option 6) or router; or set it by hand (`/etc/resolv.conf`, `resolvectl dns <iface> 192.0.2.10`, system network settings). Keep a second resolver on the clients only if you accept that internal names may fail over to it (it will answer NXDOMAIN for them).

## 13. Optional: geolocation databases

For cities and a map that work offline, download the `.mmdb` files into `/opt/dns/app/backend/geoip-data` as shown in docs/REFERENCE.md, owned by `dns`, and set `GEOIP_CITY_DB`, `GEOIP_ASN_DB` in `.env` (absolute paths). They are re-read by themselves when replaced: schedule the download monthly in cron. Without them the API uses DNS lookups (Team Cymru) for country and network.

## 14. Logs, backup, maintenance

- **Logs:** systemd: `journalctl -u dns-daemon` (and `dns-web`, `dns-dhcp`, `dns-proxy`). Supervisor writes `/var/log/supervisor/dns-*.log` and rotates them (`stdout_logfile_maxbytes`, default 50 MB, 10 backups). nginx logs are in `/var/log/nginx/` (rotated by logrotate). The DNS query history is in the database and is purged by `rundns` after `QUERY_LOG_DAYS` (default 7), together with the statistics counters.
- **Backup:** the database is the only data to protect, plus `.env`. PostgreSQL: `pg_dump -U dns dns | gzip > dns-$(date +%F).sql.gz`. MariaDB: `mariadb-dump --single-transaction dns | gzip > ...`. Run it from cron, copy it off the server, and test a restore (`psql dns < dump.sql` / `mariadb dns < dump.sql`) on a spare machine. Keep `.env` copies in a secret store: without `SECRET_KEY` nobody can use tickets signed before, but data is intact.
- **Partitioned log (MySQL/MariaDB or PostgreSQL, optional):** `manage.py partition_querylog` once splits the query log into daily partitions; `rundns` then drops old days instantly instead of running a huge `DELETE`. It rebuilds the table and writes wait meanwhile: back up first, run it when the traffic is low (see "Partitioned log" in the README).
- **Statistics counters:** the Statistics and Geolocation pages read hourly counters, not the log. `manage.py rebuild_stats` recomputes them from the log if they ever look wrong.
- **ASN index:** cron as user `dns`, nightly: `30 3 * * *  cd /opt/dns/app/backend && ../../.venv/bin/python manage.py import_asn` (about 10 s; the old index is kept if the download fails). Run it once by hand after installing.
- **Ping (GUI):** the web process sends ICMP echoes itself. On Linux that works without privileges for the groups in `net.ipv4.ping_group_range` (`sysctl net.ipv4.ping_group_range`; to allow the group of user `dns`: `sysctl -w net.ipv4.ping_group_range="<gid> <gid>"`, persisted in `/etc/sysctl.d/`, ipv6 follows the same setting); if it is closed, gunicorn falls back to the `ping` program (`iputils-ping`).
- **MAC vendors:** cron as user `dns`, nightly: `15 3 * * *  cd /opt/dns/app/backend && ../../.venv/bin/python manage.py update_oui` (a few seconds; the table in the database is replaced in one transaction and the old one is kept if the download fails). The table is downloaded from the Internet, not shipped with the code: run it once by hand after `migrate` (until then every vendor is shown as unknown); the source file is updated weekly.
- **Blocklists:** cron as user `dns`, nightly: `0 4 * * *  cd /opt/dns/app/backend && ../../.venv/bin/python manage.py import_blocklist`. The lists are managed in the GUI (*Blocklist > Public lists*: add or remove a list by URL, *Sync now*, last sync and error per list); `BLOCKLISTS` in `.env` is only the default until the list is first saved there. *Sync now* starts the same command in the background as the user of the web process, so that user needs write access to the database (it already has).
- **PostgreSQL maintenance (cron):** autovacuum does the daily work, but the blocklist table has millions of rows replaced every night, and the planner statistics and the indexes of such a table drift. `deploy/cron/dns-postgres-maintenance` (`sudo install -m 644 deploy/cron/dns-postgres-maintenance /etc/cron.d/dns-postgres-maintenance`) runs, as the `postgres` user over the local socket: a `vacuumdb --analyze` of the whole database every Sunday at 05:15 (after the 04:00 import), and on the 1st of the month at 06:00 a `reindexdb --concurrently` of `zones_blockeddomain` (it does not block the table). Not `VACUUM FULL`: it locks and rewrites the table. Output goes to the journal (`journalctl -t dns-pg-vacuum`). MariaDB: `mariadb-check --optimize dns` monthly does the same job.
- **Lost second factor:** `manage.py mfa_reset <user>`.

## 15. Hardening checklist

- `.env` mode `600`, owner `dns`; the `dns` user has no shell and no sudo.
- `DEBUG=false`, long random `SECRET_KEY`, `LOGIN_ENCRYPTION=required`, `MFA_REQUIRED=true`.
- Database and Redis listen on localhost or a private network only; each has its own password; the database user has rights on its own database only.
- Firewall: only the ports in step 9; port 53 limited to your networks (never an open resolver).
- gunicorn listens on `127.0.0.1` only; the only public entry is nginx.
- Keep the system, Python packages (`pip list --outdated`) and nginx updated; `pip install -r requirements.txt` after each release.
- Only staff users can use the GUI and only superusers the Django admin: give the flags to as few people as possible.

## 16. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The API will not start: weak `SECRET_KEY` | With `DEBUG=false` the key must have at least 50 characters. Generate a new one (docs/REFERENCE.md, "Configuration"). |
| `DisallowedHost: Invalid HTTP_HOST header: '192.168.1.23'` | The browser used an address that is not in `ALLOWED_HOSTS`. Use the configured host name, or add the address: `ALLOWED_HOSTS=dns.example.com,192.168.1.23` (and `CSRF_TRUSTED_ORIGINS=https://dns.example.com,https://192.168.1.23`, and the IP in the certificate SAN). Passkeys never work on an IP address: sign in through the host name. |
| `502 Bad Gateway` from nginx | gunicorn is down or not on `127.0.0.1:8000`: `systemctl status dns-web`, `journalctl -u dns-web` (supervisor: `supervisorctl status`, `/var/log/supervisor/dns-api.err.log`). |
| `403` "CSRF verification failed" | `CSRF_TRUSTED_ORIGINS` is missing the exact `https://host` used in the browser, or `BEHIND_PROXY` is not `true`. |
| `403` "CSRF Failed: CSRF token missing" from the API | A request that changes something carried the GUI's cookie but not the `X-CSRFToken` header. The GUI sends it by itself (reload the page if the `csrftoken` cookie was deleted); scripts must use `Authorization: Token <key>` instead of the cookie. |
| A relay agent's Leasequery gets no answer | Its address is not in *DHCP settings > Leasequery from* (`DHCP_LEASEQUERY`), empty by default. |
| Sign-in answers `403` | `LOGIN_ENCRYPTION=required` refuses plain requests: use the GUI (it encrypts), not `curl` on `/api/token/`. |
| "Invalid passkey or domain not allowed" | `WEBAUTHN_RP_ID` must be the host name without port, `WEBAUTHN_ORIGINS` the full `https://…` address; the certificate must be trusted. |
| The Django admin sends you back to the GUI | Expected: it opens only from **Django admin ↗** for superusers, and the GUI and `/admin` must share the same address. |
| `OSError: Address already in use` on port 53 | Another resolver (often `systemd-resolved` on `127.0.0.53`): bind `--address` to the server IP or disable its stub listener. |
| `PermissionError` on port 53 | the unit lacks `AmbientCapabilities=CAP_NET_BIND_SERVICE` (systemd), or under supervisor `setcap` is missing or lost after a Python upgrade (step 8). |
| `Database returned an invalid datetime value` in the admin | The database lacks time zone tables: see step 4 (`mariadb-tzinfo-to-sql`), or set `TIME_ZONE=UTC`. |
| A `.env` change has no effect | Restart **all** services: `sudo systemctl restart dns-web dns-daemon` (supervisor: `supervisorctl restart dns:*`). Only `backend/.env` is read, not `.env.prod`. |
| `mysqlclient` fails to build | Install `libmariadb-dev` (or `default-libmysqlclient-dev`), `pkg-config` and `build-essential`. |
| `ModuleNotFoundError: psycopg` / `MySQLdb` | The driver of step 4 is not installed in `/opt/dns/.venv`. |
| HTTP/3 does not work | UDP 443 is blocked, or nginx lacks `http_v3`; browsers fall back to HTTP/2 by themselves, so the site still works. |
| Redis errors in the log | Wrong `REDIS_URL` or password. The DNS daemon keeps working (it asks the upstream directly). |
| Sign-in fails right after an API restart | The key changed; the GUI fetches it again and retries once. A second failure: reload the page. |

## Fedora

Tested on Fedora 45 Server (aarch64, SELinux enforcing, firewalld). Follow the numbered steps above; this section lists only what differs on Fedora, step by step.

**1. Packages.**
```sh
sudo dnf install git python3.13 postgresql-server postgresql-contrib valkey nginx nginx-mod-stream cronie
```
- Python: the default `python3` can be newer than the version the pinned packages ship wheels for (Fedora 45 has 3.15). Create the venv with a version they support: `python3.13 -m venv /opt/dns/.venv` in step 3.
- `postgresql-contrib` gives `pg_trgm` (migration 0031); Fedora's nginx is built with `http_v3`; the DoT `stream` block needs `nginx-mod-stream`.
- Redis is Valkey on Fedora (same protocol, same `REDIS_URL`).

**2. TLS.** Fedora keeps certificates in `/etc/pki/tls/certs/` and keys in `/etc/pki/tls/private/` (SELinux label `cert_t`, which nginx may read). Use those paths in the virtual host and in `dns-dot.conf`, and after copying the files:
```sh
sudo restorecon -v /etc/pki/tls/certs/dns.example.com.pem /etc/pki/tls/private/dns.example.com.key
```

**3. System user.** As in step 3. The user's home is `/opt/dns` (mode `700`): run every command that touches it as `dns` (`sudo -u dns -H bash -lc '...'`), not as your own user with `cd /opt/dns`.

**4. PostgreSQL.** The cluster is not created by the package, and local TCP connections use `ident`, which refuses the `dns` password:
```sh
sudo postgresql-setup --initdb
sudo sed -i -E 's/^(host\s+all\s+all\s+(127\.0\.0\.1\/32|::1\/128)\s+)ident/\1scram-sha-256/' /var/lib/pgsql/data/pg_hba.conf
sudo systemctl enable --now postgresql
```
Then create the user and the database as in step 4 (`sudo -u postgres psql`, run from a directory `postgres` can read, e.g. `cd /tmp`). The data directory is `/var/lib/pgsql/data`; to use `deploy/tuning/postgresql-dns-tuning.conf`, add `include_dir = 'conf.d'` to its `postgresql.conf` and put the file in `/var/lib/pgsql/data/conf.d/` (owner `postgres`).

**5. Valkey.** Settings of step 5 in `/etc/valkey/valkey.conf` (it already listens on `127.0.0.1 -::1`), then `sudo systemctl enable --now valkey`. The units in `deploy/systemd/` start after `redis-server.service`: add `valkey.service` to their `After=` line.

**7. nginx.** There is no `sites-available`: copy the virtual host to `/etc/nginx/conf.d/dns.example.com.conf`. Fedora's `nginx.conf` has a default server on port 80 that comes first: add `default_server` to the two `listen 80` lines of the virtual host, or requests by IP address and WPAD do not reach it. For DoT, `stream` must be in the main context, not under `http`:
```sh
sudo mkdir -p /etc/nginx/stream.d
sudo cp /opt/dns/app/deploy/nginx/dns-dot.conf /etc/nginx/stream.d/     # edit the ssl_* paths
echo 'include /etc/nginx/stream.d/*.conf;' | sudo tee -a /etc/nginx/nginx.conf
```
SELinux: nginx may not connect to gunicorn or to the DNS daemon, nor listen on 853 (labelled `dns_port_t`), until you allow it:
```sh
sudo setsebool -P httpd_can_network_connect 1
sudo semanage port -m -t http_port_t -p tcp 853
sudo restorecon -R /var/www/dns
sudo nginx -t && sudo systemctl enable --now nginx
```

**Node.js for the build, as `dns`.** Use nvm in the home of `dns`, with the Node LTS and the npm of `packageManager` in `frontend/package.json`:
```sh
sudo -u dns -H bash -c 'cd /opt/dns && git clone https://github.com/nvm-sh/nvm.git .nvm && cd .nvm && git checkout $(git describe --abbrev=0 --tags --match "v[0-9]*" $(git rev-list --tags --max-count=1))'
sudo -u dns -H bash -c 'printf "%s\n" "export NVM_DIR=\"\$HOME/.nvm\"" "[ -s \"\$NVM_DIR/nvm.sh\" ] && . \"\$NVM_DIR/nvm.sh\"" >> /opt/dns/.bash_profile'
sudo -u dns -H bash -lc 'cd /opt/dns && nvm install --lts && nvm alias default "lts/*" && npm install -g npm@12.2.3'
sudo -u dns -H bash -lc 'cd /opt/dns/app/frontend && npm ci && npx ng build && rsync -a --delete dist/frontend/browser/ /var/www/dns/frontend/'
```
`/var/www/dns/frontend` and `/var/www/dns/static` belong to `dns` (`sudo install -d -o dns -g dns /var/www/dns/frontend /var/www/dns/static` before the first build). The nvm lines go in `.bash_profile`, read by the login shell of `bash -lc`.

**8. systemd.** The units of `deploy/systemd/` work unchanged (with the `After=` of step 5); SELinux runs them as `unconfined_service_t`, no policy is needed. `systemd-resolved` listens on `127.0.0.53:53` and `127.0.0.54:53`, so `rundns --address 0.0.0.0` fails with *Address already in use*: turn its stub off (the host keeps resolving through `/run/systemd/resolve/resolv.conf`):
```sh
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/no-stub.conf
sudo ln -sf ../run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

**DHCP.** The interface names are not `eth0` (e.g. `enp1s0`, `enu1u3c2`): set *Interface* in the DHCP page to the one on the LAN (`ip -br a`). A server that hands out addresses must not take its own from DHCP: give it a static address with NetworkManager, e.g.
```sh
sudo nmcli con mod "Wired connection 1" ipv4.method manual ipv4.addresses 192.0.2.10/24 ipv4.gateway 192.0.2.1 ipv4.dns "127.0.0.1 192.0.2.1" ipv4.ignore-auto-dns yes
sudo nmcli dev reapply enp1s0
```

**9. Firewall (firewalld).** The default zone of Fedora Server opens only SSH and Cockpit:
```sh
for s in dns dns-over-tls http https dhcp dhcpv6; do sudo firewall-cmd --permanent --add-service=$s; done
sudo firewall-cmd --permanent --add-port=443/udp --add-port=8080/tcp     # HTTP/3; the proxy
sudo firewall-cmd --reload
```
To limit them to the LAN, put the services in a zone with `--add-source=<your network>` instead of the default zone.

**14. Cron and the rest.** `sudo systemctl enable --now crond`; the jobs of section 11 (`crontab -u dns`) and `/etc/cron.d/dns-postgres-maintenance` work as they are. `deploy/tuning/99-dns.sysctl.conf` goes in `/etc/sysctl.d/`. Ping from the GUI works without extra setup: Fedora allows unprivileged ICMP to every group (`net.ipv4.ping_group_range = 0 2147483647`).

## Tuning

Numbers below were applied to a Raspberry Pi host (4 cores, 8 GB, database on an SD card) that runs the daemons, nginx, PostgreSQL and Redis together. Scale them to your RAM; none of them is required to run. The settings are ready to copy in `deploy/tuning/` (`99-dns.sysctl.conf`, `postgresql-dns-tuning.conf`, `redis-dns.conf`, `nginx-tuning.conf`); the blocks below explain them. Change one group, restart what it names, and check the result (see the end of this section). Keep a copy of every file you edit (`sudo cp -a file /var/backups/...`).

**Kernel** (`/etc/sysctl.d/99-dns.conf`, then `sudo sysctl --system`): a burst of queries must not overflow the UDP socket of the daemon.
```
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.netdev_max_backlog = 4096
net.ipv4.tcp_max_syn_backlog = 4096
net.core.somaxconn = 4096
net.ipv4.ip_local_port_range = 10240 65535
net.ipv4.tcp_fin_timeout = 30
vm.swappiness = 20
```

**Open files.** The daemon keeps a socket per client (`TCP_MAX_CONNS` is 1000) and a pool of database connections: the default soft limit of 1024 is too low. systemd units set `LimitNOFILE=65536`. With supervisor add `minfds=65536` under `[supervisord]` in `/etc/supervisor/supervisord.conf` (the children inherit it; check `grep "open files" /proc/<pid>/limits`).

**PostgreSQL** (`/etc/postgresql/<version>/main/conf.d/dns-tuning.conf`, needs `sudo systemctl restart postgresql`). The hot data is small; the points are fewer writes and fewer checkpoints.
```
shared_buffers = 1GB                  # about 12% of 8 GB; up to 25% on a host that does nothing else
effective_cache_size = 4GB            # what the system cache will hold: about half of the RAM
work_mem = 8MB
maintenance_work_mem = 256MB
wal_buffers = 16MB
wal_compression = on                  # fewer bytes written (SD card, small disks)
max_wal_size = 4GB
min_wal_size = 512MB
checkpoint_timeout = 15min
checkpoint_completion_target = 0.9
random_page_cost = 2.0                # 1.1 on an SSD
log_min_duration_statement = 1000     # statements slower than 1 s go to the log
```
`max_connections` (default 100) must cover `DNS_WORKERS` x 2 (UDP and TCP threads of `rundns`), the gunicorn threads, `rundhcp`, `runproxy` and a few for management commands: with `DNS_WORKERS=16` and 16 threads that is about 60.

**Redis** (`/etc/redis/redis.conf`): `maxmemory-policy volatile-lru` (see section 5), `lazyfree-lazy-eviction yes`, `tcp-keepalive 60`. `REDIS_POOL_SIZE` follows `DNS_WORKERS` by default (`DNS_WORKERS * 2 + 8`, at least 20): if you set it by hand, keep it above the number of threads, or they wait for a connection and the cache counts as down.

**nginx** (`/etc/nginx/nginx.conf`):
```
worker_rlimit_nofile 65535;
events { worker_connections 4096; }
http {
    keepalive_timeout 65;
    keepalive_requests 1000;
    open_file_cache max=2000 inactive=60s;   # the GUI files are few and hashed
    open_file_cache_valid 60s;
    open_file_cache_errors on;
    gzip_comp_level 4;
    gzip_vary on;
}
```
The sample site file (`deploy/nginx/dns.example.lan`) limits `/dns-query` to 50 requests per second per address and the login paths to 10 per minute, and `dns-dot.conf` limits DNS over TLS to 20 connections per address: raise them if many clients sit behind one NAT address.

**gunicorn**: keep `--workers 1` (the login key lives in the memory of the process) and size `--threads` for the slow requests: a domain audit holds a thread for up to 40 s. 16 threads cost 16 database connections at most.

**Check it worked**
```sh
sudo -u postgres psql -Atc "show shared_buffers"        # 1GB
redis-cli config get maxmemory-policy                    # volatile-lru
redis-cli info stats | grep keyspace                     # hits against misses: the cache at work
sudo supervisorctl status                                # or systemctl status dns-*
dig +short example.com @<server>; dig +tcp +short example.com @<server>
```
Watch `SELECT count(*) FROM pg_stat_activity` against `max_connections`, and the daemon error log for `database not reachable` after a PostgreSQL restart (it recovers by itself).

## Known limits / deferred hardening

- The MITM Root CA (`PROXY_HTTPS_MITM`) has no NameConstraints: whoever gets its key can impersonate any site to every device that enrolled it. Its key lives in the database, encrypted with a password derived from `SECRET_KEY`; rotating `SECRET_KEY` needs the CA to be created again (and re-enrolled on the devices).
- `Record` has no database `UniqueConstraint` (an index over name and value is too long for MySQL/MariaDB): writers of one zone take its row lock, so concurrent writes make no duplicates; a write that bypasses the app (raw SQL, the Django shell with `bulk_create`) can.
- Only the records, the query log, the proxy log and the imported blocklist are paged. Zones, static hosts, personal blocks and reservations are lists made by hand and come as one array; DHCP leases are cut at 1000.
- The nginx limits for DoH/DoT are estimates, not measured.

**Behaviour changes worth knowing.** Blocklist and rule-list sources must be `https://` on public addresses (no `http://`, no LAN hosts; the list keeps its old copy and the status shows the error). Custom `/regex/` rules and DNS regex entries with nested quantifiers such as `(a+)+` or `(\w+\.)*x` are skipped for safety. The proxy log window "Last 30 days" is the longest one.
