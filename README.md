# dym mailserver

The plugin of [`dym`](https://github.com/dymmer-code/dym) for the mail server of a host that takes its domains and
addresses from [Dymmer](https://dymmer.com). It keeps DKIM, the users of Dovecot, the maps of Postfix and the TLS
certificates up to date, looks after the mail kept for each mailbox, deposits the DMARC reports that arrive and tells
Dymmer what happened to the messages of its newsletters.

## Install

It needs a `dym` with plugins, and the host registered as a mail server (`dym host mail register`), which leaves the
secret of the profile where `dym` finds it.

```sh
dym plugin install dym-mailserver_0.4.3_linux_amd64.tar.gz
dym mailserver sync --dry-run
dym mailserver sync
dym mailserver status      # exit code 1 if the last run failed
dym mailserver import-dkim-key example.com original.key
```

## Configuration

`/usr/local/etc/dym/mailserver.yaml` (or `--config`, or `DYM_MAILSERVER_CONFIG`). Only `variant` is required; a
variable `DYM_MAILSERVER_VARIANT` is enough when there is no file.

```yaml
variant: jails            # or docker
users_file: /usr/local/bastille/jails/dovecot/root/usr/local/etc/dovecot/users
maps_dir: /usr/local/bastille/jails/postfix/root/usr/local/etc/postfix
jail: postfix             # jails only
jail_maps_dir: /usr/local/etc/postfix
pause_file: /var/db/mail-sync-paused
state_dir: /var/db/dym-mailserver
dkim_dir: /usr/local/bastille/jails/rspamd/root/var/lib/rspamd/dkim
rspamd_jail: rspamd       # jails only, with jail_dkim_dir and dkim_owner
jail_dkim_dir: /var/lib/rspamd/dkim
dkim_owner: rspamd:rspamd
                          # docker has dkim_uid and dkim_gid instead (11333; -1 leaves the owner)
after:                    # commands run after each complete run
  - [/usr/local/sbin/something-else]
```

| | `docker` | `jails` |
|---|---|---|
| Runs | on the Linux host of the Compose stack | on the FreeBSD host |
| Applies | touches `maps_dir/.generation`; the containers compile and reload | `postmap` and reload with `bastille` |
| Enters a service with | `docker exec <project>-<service>-1` | `jexec <jail>` |
| `users_file` | the volume `dovecot-users` | in the jail of Dovecot |
| `maps_dir` | the volume `postfix-dynamic` | in the jail of Postfix |
| `state_dir` | `/var/lib/dym-mailserver` | `/var/db/dym-mailserver` |

In `docker`, `project` (the Compose project, `dymmer-mail`) and `volumes_dir` (`/var/lib/docker/volumes`) say which
containers and volumes are the ones of the mail. Before the containers start for the first time, `dym mailserver
bootstrap` leaves what they need: empty maps and users, and a certificate of its own until the real one is issued.
`dym mailserver run` keeps the calendar, as a service of the host.

## DKIM

Each domain gets an RSA key of 2048 bits, selector `mail`, and its TXT record in Dymmer. A published key is never
replaced: with a record and no private key, or with another one, nothing is touched and the run fails for that domain
only. `import-dkim-key` installs the original key when its record already exists and matches it.

## Certificates

Only with a `certificates` section. The plugin asks the CA itself (ACME, validated by a DNS record in Dymmer):
`certbot` is not needed.

```yaml
certificates:
  hostname: mx.example.com     # the certificate Postfix and Dovecot use by default
  aliases: []                  # other names of it
  hostname_zone:               # zone of Dymmer for those names, if not their parent
  email: admin@example.com
  # directory: https://acme-staging-v02.api.letsencrypt.org/directory
```

Each domain also gets one for `mail.<domain>`, given by name (SNI) to Dovecot and Postfix. A certificate is asked
for again 30 days before its end. Using it means accepting the terms of the CA.

- What is installed and still good is kept, so taking over an installation does not ask for everything again.
- A certificate that works is never replaced by one that does not; a name that fails waits 6 hours.
- Before the CA is asked, the record has to be at every server of `resolvers`, asked at each of its addresses; an
  address that cannot be reached does not count while another one of that server answers.
- The validation records are removed after each attempt.
- `jails` asks `doveconf` about the new configuration and keeps the previous one if it is refused.

Where each file goes follows the variant, and can be changed with `default` (list of `dir`, `cert`, `key`),
`sni_dir`, `sni_dir_inside`, `dovecot_conf`, `bundle_dir`, `bundle_dir_inside` and `postfix_map`. Dovecot has to
include `dovecot_conf`, and Postfix to have `tls_server_sni_maps = hash:` of `postfix_map`.

Another service that uses the certificate of the server (a web front end, for example) can read a copy of it and be
told when it changes:

```yaml
certificates:
  extra: [{dir: /etc/web/tls, cert: fullchain.pem, key: privkey.pem}]   # more copies, besides `default`
  after_change: [[systemctl, reload, web]]                              # run when a certificate changed
```

`after_change` runs after Dovecot and Postfix were told, only when a certificate really changed, never in a dry
run. If a command fails the run fails, and all of them run again on the next one.

## Mailboxes

Three runs of their own, to be scheduled apart from `sync`:

```sh
dym mailserver usage            # tell Dymmer how much each mailbox takes
dym mailserver retention        # expire what is old in Spam and Trash
dym mailserver purge-storages   # delete the mail of the mailboxes that are gone
```

`usage` and `retention` need `doveadm`: `jails` runs it in the jail of Dovecot; elsewhere, give it as `doveadm`
(a command, e.g. `[doveadm]`). `purge-storages` only needs the mail directory (`mail_root`).

**`retention` and `purge-storages` delete nothing until their section says `apply: true`.**

```yaml
retention:
  apply: false
  days: 60
  folders: [Junk, Trash]            # exact names; never INBOX
  snapshot_dataset: pool/mail       # ZFS, optional
purge:
  apply: false
  max: 3                            # storages for each run
  snapshot_dataset: pool/mail
```

- With a snapshot configured, nothing is deleted if it cannot be taken (the last 7 and 10 are kept).
- The purge asks Dymmer again before each directory, uses its clock, never touches a home that a user has nor
  follows a link.
- A mailbox that `retention` cannot read is left whole and the run fails; the others are done.
- `usage` reports every mailbox or none.

## DMARC reports

Only on the server whose mailbox collects the aggregate reports (`rua`) of the domains, and only with this section:

```yaml
dmarc:
  mailbox: reports@example.com
  # max: 100            # newest messages read in a run
  # since_days: 14
  # reporters:          # added to Google and Microsoft; [] takes one out
  #   reports@example.net: [example.net]
```

```sh
dym mailserver dmarc --dry-run
dym mailserver dmarc
```

It needs `doveadm`, and never changes or deletes a message. Anybody can write to that mailbox, so a report is
`verified` only when the mail proves who sent it: one From, of a known reporter, and a DKIM signature of one of its
domains that verifies as of the day the mail arrived. The others are deposited unverified. Nothing is marked done when
Dymmer fails or is in maintenance.

The DKIM verification in `internal/dkimverify` is copied from
[go-msgauth](https://github.com/emersion/go-msgauth) (MIT).

## Newsletter delivery

Only on the server that sends the newsletters of Dymmer, and only with this section (`{}` takes the defaults):

```yaml
newsletters:
  # mailbox: bounces@example.com   # receives the bounces that come back later to bounce+<token>@domain
  # cdr: [/usr/local/sbin/mail-cdr]  # program of the SMTP record: `export --after N --limit M` and `status`
  # max: 200            # newest messages of the mailbox read in a run
  # since_days: 14
```

```sh
dym mailserver newsletters --dry-run
dym mailserver newsletters
```

It tells Dymmer what happened to every message whose envelope sender is `bounce+<token>@domain`: each attempt of
the SMTP record and, with a mailbox, the failures (RFC 3464) that other servers send back later. Dymmer checks that
the token, the recipient and the domain belong together. The mailbox is never changed. The place reached in the record
and the messages read are only kept once Dymmer has answered, so a failure is retried. For the later bounces, Postfix
has to deliver `bounce+<32 hex>@any-domain` to that mailbox, which is its own configuration.

## Campaigns written by email

Only on the server that holds the mailbox for them, and only with this section:

```yaml
drafts:
  # mailbox: where what is accepted is kept until it is taken. Without it the plugin keeps its own,
  #          drafts@collector.internal, which nobody can sign in to or write to
  # rspamd_dir: where the rule goes; the configuration of Rspamd in `jails`, `maps_dir` in `docker`
```

```sh
dym mailserver drafts --dry-run
dym mailserver drafts
```

Each audience of a newsletter has a secret address (`draft+<16 hex>@domain`) and the identities that may write to it,
both chosen in Dymmer. This section is all there is to set up: every run writes the whole configuration of the mail
server for it, so a change made by hand does not last, and an answer that is not valid leaves it as it was.

- In Rspamd, the rule `newsletter-drafts.lua`, its map `newsletter_drafts.map` and the line of `rspamd.local.lua` that
  loads it. It refuses, while the mail is being sent, what is not signed in as one of those identities, has another
  From or another recipient, carries attachments or embedded images, or is over 512 KB. A rule that `configtest` does
  not accept is taken away.
- In Postfix, the map `newsletter_drafts`, which delivers those addresses to the mailbox, added to
  `virtual_alias_maps`.

What arrives in the mailbox becomes a draft in Dymmer and is removed; it stays while Dymmer cannot be reached. Rspamd
marks what it accepts with a seal kept in the state directory: a message without it (Rspamd was down) is thrown away.

## Notices

Only with a `communications` section. The templates of the notices that Postfix sends (bounces and similar) come
from Dymmer and are installed as a whole, only after a command of yours accepts them:

```yaml
communications:
  file: /etc/postfix/notices.json
  check: [/usr/local/bin/checker, --check-notices, "{file}"]   # exits with an error if the file is not valid
  # inside_dir: /etc/postfix     # where the directory of `file` is for the checker, if it runs elsewhere (a jail)
```

An answer that is not ok, a maintenance, a Dymmer that does not answer or templates that the check refuses leave the
ones in use as they are. An answer equal to the file in use does not touch it.

## Corrections to the spam filter

Only with a `learning` section. The messages that users move to or out of the spam folder are put, one file each,
in a directory (`spam.<10 letters>` or `ham.<10 letters>`), and the plugin gives them to the filter in order:

```yaml
learning:
  queue: /var/spool/rspamd-learn
  owner: 68                                            # the only user whose files there are believed
  command: [rspamc, -t, "10", -j, "learn_{kind}"]       # the message is its standard input; {kind} is spam or ham
```

- The oldest goes first, and a correction that the filter cannot learn stops the run, so none overtakes another.
- What is older than 48 hours or bigger than 20 MiB is discarded. A message that was already learned, or that is too
  short for the filter to learn from, counts as done.
- Links, files of another user and files with more than one name are never read.
- It runs every minute, and again a minute after a failure.

## Record of deliveries

Only with a `cdr` section (and where the log of Postfix can be read). The plugin builds, from the log of Postfix and
its rotations (plain, `.gz` or `.bz2`), one row per attempt to deliver a message to a recipient, in a SQLite file:
who, when, the relay, the answer and what became of it. No bodies, subjects or passwords are kept.

```yaml
cdr:
  db: /var/db/mail-cdr/cdr.sqlite          # the default
  log: /var/log/maillog                    # the log of Postfix
  # journal: postfix                       # or the journal of this container
  # retention_days: 90                     # 7 to 365
```

It runs every minute inside `run`, and `dym mailserver cdr collect|export|status` is the same interface the
newsletters read (`export --after N --limit M`). What is read and where it stopped are saved together, a log that was
rotated or truncated without being read is recorded as a gap, and the run fails while there are gaps. It stops
without losing anything if there is less than 1 GiB free.

## Running as a service

`dym mailserver run` stays running and does every function on its own calendar, so nothing else has to schedule it:

```sh
dym mailserver run --syslog
```

Only what can run here is scheduled: `sync`, `usage` if `doveadm` is known, and `retention`, `purge-storages`, `dmarc`,
`newsletters` and `drafts` if their section is in the configuration. Each function runs by itself, never twice at once, and a slow one
does not hold back the others. They start a few seconds apart. The pause file and the maintenance of Dymmer are respected
as in a single run, and a failed run is tried again after 15 minutes at most. Only what changed or failed is logged.

| Function | Default |
|---|---|
| `sync` | every 5 minutes |
| `newsletters` | every 2 minutes |
| `drafts` | every minute |
| `usage`, `dmarc`, `purge-storages` | every hour |
| `retention` | every day at 04:35 |

```yaml
schedule:
  sync: {every: 10m, retry: 5m}   # at least 10s
  retention: {at: "03:00"}        # local time; every or at, not both
  dmarc: {off: true}
```

`SIGHUP` reads the configuration again (an invalid one is reported and the running one stays), and `SIGTERM` stops it
after the runs in progress, which are never cut off. Only one daemon runs per state directory. The runs by hand
(`dym mailserver usage`) share the same locks and status. A complete run also touches
`<state_dir>/<function>.last-success`, which a monitor can read: its date does not move with a failure.
The certificates, which `sync` also looks after, have a status and a marker of their own
(`certificates.last-success`): one name that cannot get its certificate does not make the users look out of date. A
certificate that fails waits 6 hours, so give that marker a limit longer than that.

## What it guarantees

- If the identities of one domain cannot be read or have a value that is not acceptable, none are published.
- An empty list of domains, or maintenance in Dymmer, changes nothing.
- A users file with users is never replaced by an empty one.
- Files are replaced atomically and keep their mode and owner.
- While `pause_file` exists nothing is done; only one run at a time.
- If applying fails, the next run does it again.
- Password hashes and the secret are never printed.

## The contract with Dymmer

What a mail server, this plugin or any other program, can ask Dymmer and must respect. Everything is JSON over HTTPS
under `/internal/v1/mail_servers`.

### Who is asking

`Authorization: Bearer <secret of the mail server profile>`, sent from one of the addresses of the registered host. A
wrong secret, another address or a server that may not work answers 401. There is no user token.

A domain belongs to the server when its MX record names the server, the server is allowed to serve it and the domain is
still active. Usage and abandoned storages are only about the domains for which this server is the one that reports
the usage.

### Answers

Success is 200 (201 for a new record) with `"status": "ok"`. An error has `"status": "error"` and a `reason`: 401, 403
(not allowed), 404 (not one of its domains), 409 (maintenance, or a conflict) or 422 (invalid request). Only `ok` counts:
anything else, or no answer, is never read as "there is nothing", and changes nothing on the server.

In maintenance, `domains` and `communications` answer 200 with `"status": "maintenance"` and an empty list; the rest
answer 409 with the reason `maintenance`.

### Requests

| Request | What it does |
|---|---|
| `GET domains` | `{domains: [name]}`, the domains of the server |
| `GET domains/:domain/identities` | `{identities: [...]}`, see below |
| `GET newsletter_drafts` | `{addresses: [{address, senders}]}`, where campaigns can be written by email |
| `POST newsletter_drafts` | `{address, sender, subject, html, text, id}`; `result` is `created` or `duplicate` |
| `GET zones/:zone/records?host=&type=` | `{records: [{id, content: {value}}]}` of a domain of the server |
| `POST zones/:zone/records` | `{record: {type: "TXT", host, time_to_live, content: {value}}}`, answers `{id}` |
| `DELETE zones/:zone/records/:id` | removes a record this server created |
| `GET usage` | `{mailboxes: [address]}`, the ones to measure |
| `PUT usage` | `{measured_at, mailboxes: [{email, used_bytes}]}`, 1 to 1000 without repeats; answers `{updated, unchanged}` |
| `GET storages` | `{server_time, retention_days, storages: [{id, domain, storage_key, name, abandoned_at, purge_after}]}` |
| `PUT storages/purged` | `{purged: [id]}`, at most 1000; answers `{purged, stale, unknown}` |
| `PUT dmarc_reports` | `{reports: [...]}`, at most 50 reports of 500 rows; answers `{results: [{index, result, reason}]}` |
| `PUT newsletter_events` | `{events: [...]}`, at most 500; answers `{applied, ignored}` |
| `GET communications` | `{communications: [...]}`, the templates of the notices of the server |
| `PUT maintenance` | `{maintenance: true \| false}` |

**Identities.** `{id, username, enabled, password_hash, mailbox, forwarding, authorizations}`. `mailbox.storage_key`
names the directory of the mail (`<domain>/<storage_key>`) and never changes; `forwarding.destination` is a list of
addresses; `authorizations` are the accounts that may send as this address.

**DNS.** Only TXT records. In its domains the server writes `_acme-challenge.mail` (life of 60 seconds at most, two at a
time) and `mail._domainkey` (a `v=DKIM1` value, published once: the same value again answers its `id`, another one is a
409 `conflict`). Other names only if Dymmer has a rule for that exact one. It deletes only what it created.

**Storages.** The clock is `server_time`, never the one of the server: nothing is deleted before `purge_after`. After
deleting the mail the server confirms the ids; one in `stale` had an owner again.

**DMARC.** Only the server that Dymmer has as collector may deposit (403 `not_collector` for the others). Each report
is `{domain, organization, reporter_email, report_id, begin, end, policy: {p, sp, adkim, aspf, pct}, rows: [{source_ip,
count, disposition, dkim, spf, header_from, envelope_from, auth_dkim, auth_spf}], verified, signer}`. `verified` is only
true when the mail that carried the report proves who sent it. The results are `accepted`, `replaced`, `duplicate`,
`unknown_domain`, `rate_limited` (send it again later) or `rejected`.

**Newsletter events.** `{token, recipient, outcome, dsn, response, queue_id, at}`, with `outcome` one of
`accepted_remote`, `deferred`, `failed` or `expired`. The token names the message; what does not match is ignored and
counted as such.

## Develop

```sh
make test
make package
```
