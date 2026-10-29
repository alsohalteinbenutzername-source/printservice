# Print-service

Print-service is a web dashboard for OctoPrint. It connects directly to
OctoPrint at `http://octopi.local`; the app and printer must be able to resolve
and reach that hostname from the app server. Printer API keys are stored with
the account's saved printer settings. Browser requests use the app server, so
the browser itself does not need to resolve `octopi.local`.

## Run locally

Install the Python dependencies and start the app:

```sh
python -m pip install -r requirements.txt
python main.py
```

Open <http://localhost:8081>. Local mode binds to loopback and does not require
Docker, a domain, TLS, or a `.env` file.

## Public deployment with Docker

### Requirements

- Debian server with Docker Engine and the Docker Compose plugin.
- A domain with an `A` record pointing to the server. Configure an `AAAA`
  record only if IPv6 is reachable.
- Inbound TCP ports 80 and 443 allowed by the server and provider firewalls.
  UDP 443 is optional for HTTP/3.

The public profile is opt-in. Set the domain and explicitly enable it in the
same shell before starting Compose; a `.env` file is not required.

PowerShell:

```powershell
$env:DOMAIN = "prints.example.com"
$env:ENABLE_PUBLIC_DEPLOYMENT = "true"
docker compose --profile public up --build -d
docker compose --profile public ps
docker compose --profile public logs -f caddy
```

Bash:

```sh
export DOMAIN=prints.example.com
export ENABLE_PUBLIC_DEPLOYMENT=true
docker compose --profile public up --build -d
docker compose --profile public ps
docker compose --profile public logs -f caddy
```

Replace `prints.example.com` with the real domain. Caddy obtains and renews the
HTTPS certificate automatically, so DNS and ports 80/443 must be ready first.
The app waits for its health check before Caddy starts proxying traffic.

Both services are in the `public` profile, so plain `docker compose up` does
not start the public stack. The app also refuses public mode unless
`ENABLE_PUBLIC_DEPLOYMENT=true`. The checked-in `.env.example` is optional;
Compose can also read settings from the shell environment.

Public registration is open. Each account has a private dashboard and saves
its own printer API keys. Use a unique password and keep the Debian host and
Docker installation updated.

## Add an OctoPrint printer

Sign in, choose **Add printer**, enter a display name and OctoPrint API key,
then choose **Connect printer**. The dashboard checks the connection and saves
the printer for later. No pairing code, connector download, extraction, or
extra installation is needed. The app only accepts the `octopi.local` host.
Printers from an older connector setup show **Reconnect required**; enter the
API key again once to keep using the same saved printer name.

Choose **Edit** on a saved printer to test a replacement API key before saving
it. Leaving the field blank keeps the existing key. Printer cards show live
connection states. The selected printer is checked every few seconds, and
offline connections are retried automatically.

**Get Info**, **Get Job/Task**, and **Get Files** show readable summaries in
the dashboard instead of raw API JSON. Other printer commands show a short
success message or a useful error.

The webcam uses an authenticated stream proxy through the app server. The app
automatically checks the active Octolapse webcam profile first, then the
OctoPrint webcam settings, including the configured flip and rotation. Use
**Reload webcam** if its stream needs to reconnect. The app server must be able
to reach the configured stream on `octopi.local`.

The app server must be on a network where `octopi.local` resolves to the
printer. This works naturally in local mode when the computer running the app
is on the printer's network. In a public Docker deployment, the server must
also be able to resolve and reach that hostname; it resolves from the server's
network, not from the user's browser. Do not expose OctoPrint directly to the
internet.

## Schedule a print

Choose a G-code file, printer, and storage location, then select a date and
time and choose **Schedule uploaded file**. The browser's local time zone is
used to convert the selection into an absolute instant, so the server's time
zone does not shift it. Keep the Debian server clock synchronized with NTP.

The uploaded G-code is stored in the app's persistent SQLite volume, and the
browser does not need to remain open. The app server must be running and able
to reach OctoPrint at the scheduled time. The server checks for due jobs
once per second. Jobs more than five minutes overdue are marked missed rather
than started late. Jobs interrupted while starting are marked failed on
restart and are not retried automatically. Pending jobs can be cancelled in
the dashboard. Each account can have up to 10 pending schedules; each file is
limited to 64 MiB and total active scheduled-file storage is limited to 1 GiB.
Scheduled print outcomes and dashboard start/restart requests appear in the
recent print history. A dashboard request is marked **Accepted** when OctoPrint
accepts it; manual-print completion is not tracked. Scheduled jobs record
their running, completed, failed, or missed status.

## Persistent data, backups, and updates

Account data, printer metadata and API keys, print history, the
session-signing secret, and scheduled uploads are stored in the `app_data`
Docker volume. Printer API keys and uploaded G-code make this volume and its
backups sensitive. Caddy's certificate and configuration state are stored in
separate named volumes. These volumes
survive container recreation and `docker compose down`; do not run
`docker compose down -v` unless you intend to delete application data and TLS
state.

Back up the `app_data` volume and verify restores before upgrades. Protect
backups as sensitive data. To rebuild after an application update, set
`DOMAIN` and `ENABLE_PUBLIC_DEPLOYMENT=true` in the shell again and run:

```sh
docker compose --profile public up --build -d
```
