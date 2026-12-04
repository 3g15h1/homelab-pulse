# Changelog

## 1.8.1 — 2026-12-04

- Test data cleanup: the tests now use neutral example addresses and names. No functional change.

## 1.8.0 — 2026-10-26

- **AI assistants can read the lab (MCP).** `POST /mcp` speaks the Model Context Protocol (Streamable HTTP), so
  an assistant such as Hermes Agent, Claude Desktop or Open WebUI can answer "is anything down?", "did last
  night's backups work?" or "what's using the most memory?" from live data. Eight tools: `lab_overview`,
  `list_guests`, `guest_details`, `health_checks`, `alerts` (with early warnings), `backups`, `recent_events` and
  `storage_and_disks`. They are **read-only**: they show what the dashboard shows and can't change anything.
- Access follows the dashboard: open while the dashboard is open; with a dashboard sign-in, use a **view link**
  as a Bearer token. Requests must be JSON, and an `Origin` header from another site is refused.

## 1.7.0 — 2026-10-16

- **Add separate Proxmox hosts on the settings page** (Settings → Proxmox hosts). Paste the `pulse-host:` line
  from `install.sh --extra-host`, or enter the address, token and CA by hand. Pulse tests the connection first,
  and says plainly what's wrong: token refused, CA doesn't match, or host unreachable. The host appears
  without a restart. Hosts added this way can be removed there too. Installer-added hosts still work as before.
- **Getting started card** on the settings page: where alerts go, other Proxmox servers, and who can see the
  dashboard. Hide it once done.
- **Update notice and one-click upgrade:** Pulse checks GitHub for a newer release twice a day (can be turned
  off) and shows "↑ vX.Y.Z available" on the dashboard. **Settings → Updates → Upgrade** installs exactly that
  release through a small root-only unit in the container, checks that Pulse comes back, and rolls back if it
  doesn't. Upgrading from 1.6 or older needs the installer once to set this up.
- Pulse now knows and logs its own version.

## 1.6.0 — 2026-10-16

- **Optional sign-in for the dashboard** (Settings → Access; open by default, as before). The admin password
  works on the new sign-in page, and so does an optional view-only **viewer password**.
- **View links:** revocable, view-only links for wall tablets and Home Assistant webpage cards (no cookies needed).
  Only a hash of each token is stored, and each link shows when it was last used.
- **Login proxy support:** trust Authelia/Authentik/oauth2-proxy's user header, only from the proxy addresses you
  list. Users you name may also change settings.
- **Works under a sub-path** (e.g. `/pulse/` behind a reverse proxy): every page and API call uses relative URLs.
- Viewers signed in with a password get a sign-out button. `/healthz` hides error details behind a sign-in.
- Admin sessions from earlier versions stay valid.

## 1.5.0 — 2026-10-16

- **More notification channels:** Discord, Telegram, Gotify, Pushover and email (SMTP with STARTTLS,
  SSL/TLS or a plain local relay), next to the webhook and ntfy. Each has a **Send test** button on the
  settings page. Severity maps to each service's priority or colour, and secrets are masked like the ntfy
  token. Channels that can't POST back link to the settings page for fixes waiting for approval.
- **Internet outages:** only channels that need the internet are skipped. A self-hosted ntfy, Gotify or
  mail server on the LAN is now still tried (before, ntfy was always skipped).

## 1.4.0 — 2026-10-16

- **Separate Proxmox hosts:** watch a second server that isn't in your cluster. `install.sh --add-host <IP>`
  creates a read-only token there over SSH once. Without SSH, run `--extra-host` on that host and pass the
  `pulse-host:` line it prints. The host appears as one more node: map hub, panel, checks, backups, early
  warnings and history. Guests are keyed per host, so the same VMIDs on both are fine. The dashboard shows
  each guest's real VMID, and `overrides.json` names them `<host>/<vmid>`. A taken node name becomes
  `name@host`. If the host is unreachable, its node shows offline and dependent alerts are held. A host
  never reached since Pulse started raises "Pulse can't reach Proxmox host …". Each host's own CA is used
  for its Proxmox UI check. Self-healing stays on the gate's host. Also `--list-hosts` and `--remove-host`.
- **Fix: false "Gateway is not answering" alert.** In unprivileged containers the service user may not be
  allowed to ping, so every ping failed. The installer now allows unprivileged ICMP for Pulse's group, and the
  gateway check falls back to a TCP probe (a refused connection proves the host is up) wherever ping is denied.
- **Fix: `http_contains` in overrides.json** was documented in 1.3.0 but rejected by the validator, which then
  ignored the whole file.
- Self-healing no longer asks the gate about Pulse's own guest (or anything else it refused) on every
  discovery pass. A refusal is remembered for an hour, which keeps the gate log quiet.
- Discovery scans port 2283, so Immich is recognised on its default port.
- Demo mode adds a separate host (`mini`) whose VMIDs repeat the cluster's.

## 1.3.0 — 2026-10-14

- **Expanded alerting.** New alert kinds: Internet unreachable, gateway not answering, and lab DNS
  not resolving (new built-in ping/DNS probes, so an ISP outage no longer looks like every service
  dying at once); guest flapping (3 unexplained restarts in an hour → one summary); new service
  appeared (new open port); guest IP changed. New early warnings: ZFS pool health, backup-storage
  fill forecasting (separate thresholds from regular storage), and opt-in Proxmox update checks
  (`install.sh --with-updates` grants the token `Sys.Modify` for this; default token unchanged).
  HTTP checks can now require a page keyword via `overrides.json` (`http_contains`).
- **Dependency suppression:** when a node goes offline, its guests' and services' alerts are held
  (not dropped, not sent) until the node recovers — one message per incident.
- **Internet down:** ntfy is skipped while the internet is unreachable (it can't deliver); the alert
  notes this and the local webhook still fires.
- Docs: `docs/alerting.md` describes every check, its generic mechanism, and its setting.

## 1.2.2 — 2026-10-14

- **Installable app (PWA):** PNG icons (180/192/512 px plus a maskable 512 px) generated from the Pulse
  icon, wired into the web manifest and the iOS touch icon; the server now serves  with the right
  content type. Add the dashboard to the home screen from Safari/Chrome for a fullscreen app experience.

## 1.2.1 — 2026-10-14

- **Settings page redesigned:** a "Right now" status strip; Notifications with per-channel health, last-delivery
  info and test buttons; "When Pulse speaks up" in plain language (kinds, timing, quiet hours); Early warnings
  with tunable rules; Silenced with search-based muting and mute-from-attention; Self-healing with mode cards,
  pending-fix approvals, recipes and inline target overrides; a merged Activity log; collapsed Advanced section.
  Changes auto-save with a "Saved" confirmation instead of per-section save buttons.

## 1.2.0 — 2026-10-14

- **Self-healing (opt-in):** first-response fixes run through a narrow, audited gate on the Proxmox host
  (`install.sh --enable-heal`). Modes Off / Dry run (default) / Ask first ("Run fix" button in Home Assistant
  and ntfy notifications) / Automatic. A fix that works sends one message ("…was down; restarted X; back
  after 40 s"); one that doesn't adds "tried: …" to the alert.
- **Recipes:** JSON files that match on what Pulse discovers (alert, product, port, tags, warning rule), so they
  work in any lab. Built-ins: restart the service or Docker container behind a check, container disk cleanup,
  nginx/Caddy reload, Home Assistant Core check-and-restart (HAOS), Pi-hole DNS, Jellyfin, Plex. Your own go in
  `/etc/pulse-heal/recipes.d/`. Safety lint, per-recipe hourly limits, lab-wide budget, kill switch, deny list.
- Settings page: self-healing section with recipe tests (dry run), learned targets and overrides, history.
- Docs: `docs/recipes.md` (schema, matching, trust model, writing and contributing recipes).

## 1.1.0 — 2026-10-13

- **Alerts** to a generic webhook (e.g. Home Assistant) and/or ntfy: service down, node offline, Proxmox
  unreachable, guest stopped unexpectedly, backup failed, early warnings. Recovery messages, grouping
  (one message per incident), quiet hours with a morning summary, mutes, optional reminders. Restart-safe.
- **Early warnings** with an Attention strip: storage forecast from Proxmox RRD history, certificate
  expiry, SSD wear/SMART, guests without a recent backup, node memory, container disks.
- **History that lasts:** Day/Week/Month/Year graphs from Proxmox RRD; uptime per check (24 h / 7 d / 30 d);
  activity feed, alert state and settings kept in SQLite (`/var/lib/homelab-pulse/pulse.db`).
- **Settings page** (`/settings`) behind an admin password (PBKDF2, signed 30-day session, rate-limited,
  CSRF header). Installer generates and prints the password; `homelab-pulse-passwd` resets it.

## 1.0.0 — 2026-10-12

First public release.

- Discovers nodes, guests, IPs (LXC interfaces, QEMU guest agent, static/cloud-init config) and
  services (port scan + HTTP/TLS/DNS/banner fingerprinting) by itself; new guests appear within a minute.
- Multi-node clusters: one hub per node on the map, per-node host panels and backups, shared storage.
- Health checks are planned from discovery; tags (`pulse-*`) and `overrides.json` steer it.
- One-command installer for Proxmox hosts (LXC + read-only PVEAuditor token), upgrade in place.
- Demo mode simulates a two-node cluster through the same code paths.
