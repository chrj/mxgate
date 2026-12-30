# mxgate

An MX server that filters and rewrites the incoming mail of your domains, before it goes to your mail server. It refuses bad mail in the SMTP session, rewrites addresses, and gives each mailbox its own destination. The mail server behind it is the *upstream*. It can be a hosted service, such as Google Workspace, or a server of your own.

```mermaid
---
config:
  layout: dagre
  look: classic
  flowchart:
    wrappingWidth: 300
---
flowchart LR
    sender["Sender"] -->|"port 25"| filter

    subgraph mxgate
        direction LR
        filter["<b>Filter</b><br/>SPF, DKIM, DMARC<br/>blocklists, rate limits<br/>header rules"]
        rewrite["<b>Rewrite</b><br/>recipient, sender<br/>added header fields"]
        route["<b>Route</b><br/>by mailbox, domain<br/>or pattern"]
        filter -->|"clean or tagged"| rewrite --> route
    end

    filter -.->|"rejected"| sender
    route --> upstream["Your mail server"]
    route --> forward["Another address"]
    route --> maildir["Maildir"]
    route --> command["Program"]
    filter <-->|"HTTP"| rspamd["<b>rspamd</b><br/>content scan (optional)"]

    classDef outside fill:#57606a,stroke:#8b949e,color:#fff
    classDef filter fill:#0969da,stroke:#54aeff,color:#fff
    classDef rewrite fill:#8250df,stroke:#c297ff,color:#fff
    classDef route fill:#1a7f37,stroke:#4ac26b,color:#fff
    classDef scan fill:#bc4c00,stroke:#fb8f44,color:#fff
    class rspamd scan
    class sender,upstream,forward,maildir,command outside
    class filter filter
    class rewrite rewrite
    class route route
    style mxgate fill:none,stroke:#8b949e
    linkStyle 3 stroke:#e5534b
```

- Filters: SPF, DMARC (with DKIM), DNS blocklists, reverse DNS, blocked addresses and networks, header rules, rate limits, and a content scan with [rspamd](https://rspamd.com).
- Each filter can reject a message, tag it as spam, or be off.
- A route can replace the recipient, and the envelope sender of a forwarded message. The relay adds the results of its checks as header fields, and it does not change the body.
- Each domain and each mailbox can have its own destination: a mail server, a Maildir, a program, or another address.
- The audit log has one record for each decision. Both logs use `log/slog`, as JSON or as text.
- Health checks and metrics for Prometheus.
- One static binary and one TOML file. There is no database and no queue.

It uses [`chrj/smtpd`](https://github.com/chrj/smtpd) for the server and `net/smtp` for the connection to the upstream.

## How it works

The relay opens a transaction with the upstream while the sender waits. The sender gets the answer of the upstream to each recipient and to the message. As a result, the relay has no queue, and it never sends a bounce. If the upstream is not reachable, the sender gets a temporary error and tries again later.

The relay does not change the fields and the body that a DKIM signature covers. It adds these fields at the top:

| Field | Purpose |
|---|---|
| `Received` | Holds the address of the sender. The upstream can use it for its own checks. |
| `Authentication-Results` | The results of the reverse DNS, SPF, DKIM and DMARC checks. |
| `Received-SPF` | The SPF result with its inputs. |
| `X-MXGate-Verdict` | `clean`, or `spam` with the reasons. A rule of the upstream can match this field. |

The relay removes incoming fields that start with its own prefix. It also removes an `Authentication-Results` field that carries its own name. A sender can thus not forge them.

### Why the relay checks DMARC

The upstream gets each message from the relay and not from the sender. Its own SPF check then sees the wrong address, so it can no longer enforce the DMARC policy of the sender correctly. Google, for example, says that Gmail does not enforce this policy for [mail from an inbound gateway](https://knowledge.workspace.google.com/admin/gmail/advanced/set-up-an-inbound-mail-gateway).

Without a check in the relay, a policy of `p=reject` on your own domain stops protecting your users. The relay therefore enforces DMARC by default.

## Requirements

- Linux, with systemd or with [Docker Compose](#container).
- [Go](https://go.dev/dl/) 1.27 or later, if you build the binary.
- A host with a static public IP address and a reverse DNS name. If the relay sends over IPv6, that address also needs one, or servers such as Gmail can refuse the mail. `outgoing.local_address` selects the address.
- Port 25 open for incoming connections, and for outgoing connections if the upstream uses it. Many hosting providers block outgoing connections to port 25.
- A TLS certificate for the name of the host.
- Administrator access to the upstream, and to the DNS of the domain.
- An upstream that offers STARTTLS with a valid certificate. `outgoing.require_tls` can permit an upstream without STARTTLS.

## Installation

1. Get the source, build the binary and install it.

   ```sh
   git clone https://github.com/chrj/mxgate.git
   cd mxgate
   make build
   sudo install bin/mxgate /usr/local/bin/
   ```

2. Copy the configuration, the systemd unit and the logrotate file.

   ```sh
   sudo install -D -m 644 config.example.toml /etc/mxgate/config.toml
   sudo install -m 644 deploy/mxgate.service /etc/systemd/system/
   sudo install -m 644 deploy/logrotate.conf /etc/logrotate.d/mxgate
   ```

3. In `/etc/mxgate/config.toml`, set `hostname`, `domains`, `destinations` and `routes`.
4. In `/etc/systemd/system/mxgate.service`, set the two certificate paths.
5. Start the relay.

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now mxgate
   ```

6. Make sure that the host can reach each destination. Do this while the service runs, because systemd gives the certificate only to a running service.

   ```sh
   sudo mxgate -check
   ```

The relay reads the certificate at the start. Restart it after each renewal. For certbot, put this command in `/etc/letsencrypt/renewal-hooks/deploy/`:

```sh
systemctl restart mxgate
```

### Container

Each release has an image for `linux/amd64`, `linux/arm64` and `linux/arm/v7`. [`deploy/compose.yaml`](deploy/compose.yaml) runs it with Docker Compose.

1. Get the Compose file and the example configuration, and make the directory of the audit log.

   ```sh
   base=https://raw.githubusercontent.com/chrj/mxgate/main
   sudo mkdir -p /srv/mxgate /etc/mxgate
   sudo install -d -m 700 /var/log/mxgate
   sudo curl -fo /srv/mxgate/compose.yaml $base/deploy/compose.yaml
   sudo curl -fo /etc/mxgate/config.toml $base/config.example.toml
   ```

2. In `/etc/mxgate/config.toml`, set `hostname`, `domains`, `destinations` and `routes`. Set `spool_dir` to `/tmp`, and set the paths of the certificate:

   ```toml
   [tls]
   cert_file = "/etc/letsencrypt/live/mx.example.com/fullchain.pem"
   key_file = "/etc/letsencrypt/live/mx.example.com/privkey.pem"
   ```

3. In `/srv/mxgate/compose.yaml`, replace `mx.example.com` with the name of your certificate.
4. Make sure that the configuration is valid and that the host can reach each destination.

   ```sh
   cd /srv/mxgate
   sudo docker compose run --rm mxgate -check
   ```

5. Start the relay, and read its log.

   ```sh
   sudo docker compose up -d
   sudo docker compose logs -f
   ```

To install a newer version:

1. Read [CHANGELOG.md](CHANGELOG.md).
2. In `/srv/mxgate/compose.yaml`, change the tag of the image to the new version.
3. Run `sudo docker compose pull`, and then `sudo docker compose up -d`.

The relay reads the certificate at the start. For certbot, put this command in `/etc/letsencrypt/renewal-hooks/deploy/`:

```sh
docker restart -t 45 mxgate
```

- CAUTION: Keep `network_mode: host`. In another network, Docker can replace the address of the sender with one of its own. SPF, the blocklists and the rate limits then use the wrong address.
- The container runs as root with one capability, to open port 25 and to read the key. Its file system is read-only.
- If a route has a `maildir`, mount its directory. The image has no other programs, so a route with `command` needs an image of your own.
- [`deploy/logrotate.conf`](deploy/logrotate.conf) also works for the audit log of the container.

| Tag | Image |
|---|---|
| `X.Y.Z` | One release. This tag does not change. The Compose file uses it. |
| `X.Y` | The newest release that starts with `X.Y`. |
| `latest` | The newest release. |

Each image has a signed attestation of its source and one with the list of its contents (SBOM). To make sure that an image comes from this repository, use the GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/chrj/mxgate:latest --owner chrj
```

## Move your mail to the relay

For Google Workspace, follow [its own guide](docs/google-workspace.md). For another upstream, do these steps in this order. Mail continues to arrive during the move.

1. Make the upstream trust the addresses of the relay, IPv4 and IPv6. All mail now comes from these addresses. The upstream must not apply its SPF check, its blocklists, its greylisting or its rate limits to them.
2. If you want tagged messages in the spam folder, add a rule to the upstream. The rule must match the field `X-MXGate-Verdict` with a value that starts with `spam`.
3. If the domain has an MTA-STS policy, add the name of the relay to it.
4. Send a test message directly to the relay. Then read its header in the mailbox.
5. Change the MX record of the domain to the relay. Remove the old MX records.
6. Wait until the TTL of the old MX records ends. Then make the upstream refuse incoming mail from all other addresses.

CAUTION: Do step 6. Without it, a sender can connect directly to the upstream and avoid each filter of the relay.

CAUTION: Do not keep the upstream as a second MX. Spammers often use the MX with the lowest priority. If the relay is down, other servers keep their mail and try again, usually for some days.

The default configuration rejects only mail that fails DMARC with `p=reject`. The other filters tag the message. Read the audit log for some days before you set them to `reject`.

## Configuration

The configuration is one [TOML](https://toml.io) file. The default path is `/etc/mxgate/config.toml`, and `-config` gives another one. An unknown key is an error. Only `hostname`, `domains` and a route for each domain are required. A duration is a string, such as `"30s"` or `"5m"`.

`limits.max_hops` in this table is the key `max_hops` under `[limits]`. Put the keys without a dot, such as `hostname`, before the first table:

```toml
hostname = "mx.example.com"
domains = ["example.com"]

[limits]
max_hops = 50

[routes]
"*@example.com" = { smtp = ["mail.example.com:25"] }
```

| Key | Default | Description |
|---|---|---|
| `listen` | `[":25"]` | Addresses to listen on, such as `192.0.2.1:25` and `[2001:db8::1]:25`. `:25` is each address of the host. |
| `hostname` | | Name of the MX host. The greeting, EHLO and the added fields use it. |
| `greeting` | `<hostname> ESMTP mxgate (https://github.com/chrj/mxgate)` | Text of the greeting. Start it with `hostname`. |
| `domains` | | Domains to take mail for. The relay refuses each other domain, and also subdomains that are not in the list. |
| `mailboxes` | | The mailboxes of a domain. See [Mailboxes](#mailboxes). |
| `routes` | | The destination of each mailbox. See [Routes](#routes). |
| `destinations` | | Names for destinations. See [Routes](#routes). |
| `spool_dir` | system default | Directory for the message that is in transfer. |
| `shutdown_timeout` | `30s` | Time that messages in progress get at a stop. A client between two messages gets a `421` at once. |
| `log.level` | `INFO` | `DEBUG`, `INFO`, `WARN` or `ERROR`. The log goes to the standard error. |
| `log.format` | `text` | `text` or `json`. |
| `audit.file` | `-` | Path of the audit log. `-` is the standard output. |
| `audit.format` | `json` | `text` or `json`. |
| `http.listen` | | `host:port` for the health checks and the metrics. Without it, the relay does not serve them. See [Monitoring](#monitoring). |
| `tls.cert_file`, `tls.key_file` | | Certificate chain and key, in PEM form. Without them, the relay does not offer STARTTLS. |
| `tls.min_version` | `1.2` | `1.2` or `1.3`. |
| `tls.require` | `false` | Refuse senders that do not use STARTTLS. |
| `tls.require_from`, `tls.require_for` | `[]` | Refuse some mail without STARTTLS. See [Encryption](#encryption). |
| `outgoing.require_tls` | `true` | Refuse a server without STARTTLS. A route can replace this value. The relay always validates the certificate if there is one. |
| `outgoing.min_tls_version` | `1.2` | `1.2` or `1.3`, for a server that offers STARTTLS. A route can replace this value. |
| `outgoing.local_address` | system default | The address of this host to send from. The relay then reaches only servers with an address of the same family, IPv4 or IPv6. |
| `outgoing.connect_timeout` | `15s` | Time for a connection to a server. |
| `outgoing.command_timeout` | `1m` | Time for each command. |
| `outgoing.data_timeout` | `5m` | Time to send a message, and again to wait for the reply. It is also the time that a `command` of `routes` can run. |
| `dns.server` | system default | `host:port` of a resolver. |
| `dns.timeout` | `10s` | Time for each check, with all of its lookups. |
| `limits.max_connections` | `100` | Open connections. |
| `limits.max_recipients` | `100` | Recipients of one message. |
| `limits.max_rejected_recipients` | `10` | Refused recipients before the relay closes the session. A refusal of a [blocklist](#blocklists) at `helo` or `mail` also counts. |
| `limits.max_message_bytes` | `52428800` | Size of a message, with the `<CRLF>` of each line. |
| `limits.max_header_bytes` | `524288` | Size of a header. |
| `limits.max_hops` | `100` | `Received` fields in a message. More of them mean a mail loop. |
| `limits.max_dkim_signatures` | `10` | Signatures to check in one message. |
| `limits.read_timeout`, `limits.write_timeout` | `1m` | Time to wait for the sender. |
| `limits.data_timeout` | `10m` | Time for the sender to send a message. |
| `rate_limit.*` | | See [Rate limits](#rate-limits). |
| `headers.prefix` | `X-MXGate-` | Start of the names of the fields of the relay. |
| `headers.authentication_results`, `headers.received_spf`, `headers.verdict` | `true` | Add the field. The relay always adds `Received`. |
| `filter.*` | | See [Filters](#filters). |

### Mailboxes

A route such as `*@example.com` takes each mailbox of the domain. The relay then asks the upstream about each recipient, and the sender gets the answer. The relay can also refuse unknown mailboxes itself, without a connection to the upstream. Give it the mailboxes of the domain:

```toml
[mailboxes]
"example.com" = ["alice", "sales"]
```

- Put the domain in quotes, and write only the part before the `@`.
- List each user, alias and group that takes mail. The relay refuses each other one with `550 5.1.1`, also from `filter.trusted_networks`.
- `alice` also takes mail for `alice+news`. `postmaster` does not need an entry.
- For a domain without an entry, the upstream decides.
- An entry does not replace a route. Each mailbox in the list needs a route that matches it.

The upstream still gives its answer to each mailbox that the relay takes.

Some servers accept each recipient and send a bounce later. Behind the relay, such a server sends the bounce for an unknown mailbox. If your upstream does this, list the mailboxes here.

### Routes

A route gives a mailbox its destination. Each domain in `domains` needs at least one route. The relay refuses a mailbox without a route with `550 5.1.1`.

```toml
[destinations]
mail = { smtp = ["mail.example.com:25"] }

[routes]
"*@example.com" = { to = "mail" }
"alice@example.com" = { maildir = "/var/mail/alice" }
"tickets@example.com" = { command = ["/usr/local/bin/new-ticket", "--queue", "support"] }
"bob@example.com" = { forward = "bob@example.org", sender = "relay@example.com" }
"sales@example.com" = { smtp = ["mail.example.net:25"] }
"*@example.net" = { maildir = "/var/mail/example.net" }
"carol@example.com" = { copy = [
  { to = "mail" },
  { maildir = "/var/mail/carol" },
] }
```

Each route has exactly one of these keys:

| Key | Destination |
|---|---|
| `maildir` | A Maildir on this host. The relay makes the last directory of the path, but not its parent. |
| `command` | A program on this host. It gets the message on its standard input. |
| `forward` | Another address. The relay sends the message to the MX hosts of its domain. |
| `smtp` | Mail servers, as `host:port`. The relay tries them in order, and the address of the recipient stays the same. |
| `to` | The name of an entry in `destinations`. Use it for a destination of more than one route. |
| `copy` | A list of routes that each get the message. See [Copies](#copies). |

A route can also have these keys:

| Key | Description |
|---|---|
| `sender` | Only for `forward`: the envelope sender of the forwarded message. |
| `recipient` | Only for `smtp`, and for `to` if that destination has `smtp`: the address that the server gets as the recipient. See [Role addresses](#role-addresses). |
| `require_tls`, `min_tls_version` | Only for `forward` and `smtp`: replace the values of `outgoing`. |
| `rbl` | The name of a policy for the [blocklists](#blocklists). A route in a `copy` cannot have it. |

An entry in `destinations` has the same keys as a route, but not `to`, `copy` and `rbl`. A route with `to` can have only `recipient` and `rbl` as other keys.

- The filters come first, also for a mailbox with a route.
- A route for `alice` also takes mail for `alice+news`, if no other route matches that address better. See [Patterns](#patterns).
- RFC 5321 requires that each domain takes mail for `postmaster`. If a domain has no route such as `*@example.com`, add a route for `postmaster@example.com`, or for `postmaster@*`.
- A mail server does not see mail for another destination, so its spam filter has no effect on it. A mail program or a script can read the verdict in the field `X-MXGate-Verdict`.

#### Patterns

An address can be a pattern with the syntax of file names in a shell. It always matches the whole address, and the case has no effect. The relay uses [`path.Match`](https://pkg.go.dev/path#Match) of Go:

- `*` stands for any number of characters, also for none. It also matches a `/`, which it does not in `path.Match`.
- `?` stands for one character.
- `[0-9]` stands for one of the characters in the brackets, and `[^0-9]` for one that is not there. There is no count, so write the brackets again for each character.

| Address | Matches |
|---|---|
| `*@example.net` | Each mailbox of `example.net` |
| `ticket-*@example.com` | `ticket-1@example.com`, `ticket-new@example.com` |
| `bounce-[0-9][0-9][0-9]@example.com` | `bounce-123@example.com`, but not `bounce-1234@example.com` |
| `*@*.example.com` | Each mailbox of each subdomain in `domains`, but not of `example.com` itself |
| `abuse@*` | `abuse` at each domain in `domains` |

- If more than one route matches, the one with the most characters before the `@` wins. `*`, `?` and brackets do not count. `alice@example.com` and `abuse@*` thus win over `*@example.com`.
- If that number is the same, the one with the most characters after the `@` wins. Then the one with fewer `*` wins, and then the last one in ASCII order.
- A pattern never adds a domain. The relay takes mail only for `domains`.
- If a domain has a list in [`mailboxes`](#mailboxes), a route also makes the mailboxes that it names exist, such as `alice` or `ticket-*`. `*@example.com` names no mailbox, so the relay still refuses each mailbox that is not in the list.

#### Role addresses

Use `recipient` to send the mail for an address to another mailbox on your mail server:

```toml
[routes]
"alice@example.com" = { to = "mail" }
"abuse@example.com" = { to = "mail", recipient = "alice@example.com" }
"postmaster@example.com" = { to = "mail", recipient = "alice@example.com" }
```

The address does not need to exist on the server. The message does not change, so its `To` field still shows the address that the sender used. The audit log also has that address.

`forward` cannot do this, because the MX record of your domain is the relay.

The filters and `tls.require_for` use the address of the sender's `RCPT TO`, and not `recipient`.

#### Copies

`copy` holds any number of routes, of any kind. Each of them gets the message, but the sender gets only one answer. The relay therefore works in this order:

1. At `RCPT TO`, it asks each server in the list. If one of them refuses the recipient or does not answer, the sender gets that error, and no destination gets the message.
2. It stores the message in each Maildir, but a mail program does not see it yet.
3. It sends the message to the servers and the programs, in the order of the list.
4. It shows the message in each Maildir.

This table shows what a fault in step 3 does:

| Fault | Result |
|---|---|
| The first server or program does not take the message | The sender gets that error. No destination gets the message. |
| Another one refuses the message for good | The sender gets a success, because a new try has the same result. The other destinations get the message. The log has a warning, and `upstream_reply` in the audit log holds the refusal. |
| Another one has a temporary error | The sender sends the message again later. The ones that already took it can get it two times. A Maildir gets it one time. |

Put the most important server or program first. A `copy` with one server and any number of Maildirs delivers to all of them or to none.

A message for more than one recipient needs a transaction for each recipient if the `copy` has two servers or a program.

#### Recipients with different destinations

The sender gets one answer to a message, so all recipients of a transaction must have the same destination. If a message has recipients with different destinations, the relay takes the ones that match the first recipient. The others get `452`, and the sender sends the message to them in a new transaction. Some senders wait some minutes before they do this.

#### Maildir

The files belong to the user of the service, and only that user can read them. Run the relay and the IMAP server as the same user. The systemd unit gives the relay a user of its own and write access to `/var/lib/mxgate` only. Change this with `systemctl edit mxgate`, for example:

```ini
[Service]
DynamicUser=no
User=vmail
ReadWritePaths=/var/mail
```

#### Command

The program gets the message with `LF` line endings and a `Return-Path` field. The environment holds `PATH`, `SENDER` and `RECIPIENT`. No shell reads the command.

| Exit status | Answer to the sender |
|---|---|
| 0 | The message is delivered. |
| 65, 67, 69, 77 | A permanent error. These are `EX_DATAERR`, `EX_NOUSER`, `EX_UNAVAILABLE` and `EX_NOPERM`. |
| Each other status | A temporary error. The sender tries again later. |

The sender waits while the program runs. If the connection ends before the answer, the sender sends the message again, so the program can get a message two times. After an error, the log holds the first 1024 bytes of the standard error of the program.

CAUTION: The sender chooses `SENDER` and the part after the `+` in `RECIPIENT`. In a shell script, put these variables in double quotes.

The program runs with the limits of the systemd unit. It cannot use `sudo`, for example.

#### Forward

The server of the new address does its SPF check on the address of the relay. The original sender does not permit this address, so the check fails. Some servers then refuse a message without a DKIM signature. The original sender gets this refusal.

If you set `sender` to an address of your own domain, the SPF check can pass. The SPF record of that domain must permit the relay. Bounces that the other server sends later then go to `sender`, and not to the original sender.

CAUTION: The relay also forwards messages with the verdict `spam`. Many of them harm the reputation of your IP address. Set the filters to `reject` before you forward much mail.

### Encryption

By default, the relay takes mail with and without STARTTLS, because some senders do not support it. `tls.require` refuses all mail without STARTTLS, and you lose the mail of those senders. The other two keys apply to a part of the mail:

```toml
[tls]
require_from = ["bank.example"]
require_for = ["alice@example.com"]
```

- `require_from` holds envelope senders, and `require_for` holds recipients. Each entry is an address or a domain. A domain also matches its subdomains, and `alice@example.com` also matches `alice+news@example.com`.
- For all three keys, the sender gets `530 5.7.10` at `RCPT TO`. This is a permanent error. The audit log has an event for each refused recipient.
- All three keys also apply to `filter.trusted_networks`.
- A bounce has no envelope sender, so `require_from` does not match it.
- The relay does not check the certificate of a sender. These keys protect the content on the network, and they do not prove who the sender is.

Before you refuse mail, look at `mxgate_client_tls_total` or at the field `tls` in the audit log. An event without this field came without encryption.

For outgoing mail, `require_tls` and `min_tls_version` have a value for all servers under `outgoing`, and a route or a destination can replace it:

```toml
[destinations]
mail = { smtp = ["mail.example.com:25"], min_tls_version = "1.3" }
```

CAUTION: Keep `require_tls` at `true` if you set `min_tls_version`. Without it, a server that does not offer STARTTLS gets the mail without encryption.

There is no setting for the ciphers. The Go library ignores their order, and it has no selection for TLS 1.3.

The relay sends no TLS session tickets, because the mail servers of Microsoft [can close the connection](https://go.dev/issue/70232) when they get one. A sender that comes back does the full handshake again.

### Filters

The action of a filter is `off`, `tag` or `reject`. `tag` relays the message with the verdict `spam`.

| Key | Default | Description |
|---|---|---|
| `filter.dmarc` | `reject` | `reject` obeys the policy of the domain in `From`: `p=reject` rejects, and `p=quarantine` tags. `tag` tags in both cases. |
| `filter.spf` | `tag` | Matches the SPF result `fail`. `tag` does not apply if DMARC passes, because a forwarder breaks SPF. |
| `filter.rbl.lists`, `filter.rbl.policies` | none | DNS blocklists for the address of the sender. See [Blocklists](#blocklists). |
| `filter.no_reverse_dns` | `off` | Matches an address without a reverse name that resolves back to it. |
| `filter.malformed` | `tag` | Matches a header that is not valid, and one without exactly one author domain. |
| `filter.blocked_senders` | `[]` | Addresses and domains of the envelope sender to reject. A domain also matches its subdomains. |
| `filter.blocked_recipients` | `[]` | Addresses and domains to reject as recipients. A domain also matches its subdomains. |
| `filter.blocked_networks` | `[]` | Networks to reject, such as `192.0.2.0/24`. |
| `filter.trusted_networks` | `[]` | Networks that skip each filter and the rate limits. They can still send only to `domains`. |
| `filter.rspamd.action` | `off` | See [rspamd](#rspamd). |
| `filter.rspamd.url` | `http://127.0.0.1:11333` | Address of the normal worker of rspamd. |
| `filter.rspamd.timeout` | `10s` | Time for each scan. Keep it longer than the `task_timeout` of rspamd, which is 8 seconds by default. |
| `filter.header_rules` | `[]` | Rules with `header`, `pattern` and `action`. `pattern` is a [Go regular expression](https://pkg.go.dev/regexp/syntax) for the decoded value. |

Each header rule is a table of its own. In single quotes, a backslash of a pattern stays as it is:

```toml
[[filter.header_rules]]
header = "Subject"
pattern = '(?i)\bfree money\b'
action = "tag"
```

#### Blocklists

The relay asks each blocklist in `filter.rbl.lists` about the address of the sender, at the start of the connection. The key is the DNS zone of the list. A zone holds dots, so write it in quotation marks:

```toml
[filter.rbl.lists]
"zen.spamhaus.org" = { action = "reject", stage = "rcpt" }
"bl.spamcop.net" = { action = "tag" }

[filter.rbl.policies.lenient]
"zen.spamhaus.org" = "tag"

[routes]
"alice@example.com" = { to = "mail" }
"postmaster@example.com" = { to = "mail", rbl = "lenient" }
"*@example.net" = { to = "mail", rbl = "lenient" }
```

`action` is `off`, `tag` or `reject`, and the default is `tag`. If a sender is in more than one list, `reject` wins.

The log shows each connection from a listed address. It also has a line for each refusal and each tag of a blocklist, with the lists that caused it. That line holds the sender and the recipients if the relay knows them at that stage. These addresses are personal data in many countries.

`stage` says when `reject` applies. It has no effect on `tag`:

| Stage | The relay refuses | The audit log also holds |
|---|---|---|
| `helo` | The greeting | |
| `mail` | The sender | The sender address |
| `rcpt` (default) | Each recipient | The sender and the recipient |
| `data` | The message, after it arrived | The sender, all recipients, the `Message-ID`, and the DKIM and DMARC results |

A policy replaces the actions of the lists that it names. The other lists keep their own actions. A route selects a policy with `rbl`, and a route without `rbl` uses the actions in `filter.rbl.lists`.

- The relay does not know the recipient at `helo` and `mail`. A policy thus cannot name a list with one of these stages.
- A sender that is in a list by mistake can still write to an address with a lenient policy. Use one for `postmaster` and `abuse`.
- A message has one verdict and one reply. If the policies of two recipients give different results for a listed sender, the second recipient gets `452`. The sender then sends the message to it in a new transaction.

Large public DNS resolvers do not work with many blocklists. Spamhaus, for example, refuses their queries. The relay reads such a refusal as "not listed" and writes a warning to the log. Run a resolver on the host, or set `dns.server`.

If a lookup fails, the message still passes, with two exceptions. An SPF or DKIM lookup that can change a DMARC rejection gives the sender a temporary error. An SPF lookup does the same if `filter.spf` is `reject`.

### Rate limits

A sender over a limit gets a temporary error: `421` for a connection, which the relay then closes, and `450` for a message. A mail server then tries again later, so the mail is late but not lost.

| Key | Default | Description |
|---|---|---|
| `rate_limit.ipv4_prefix`, `rate_limit.ipv6_prefix` | `32`, `64` | Size of a network. The addresses of a network share its limits. |
| `rate_limit.connections` | on, `60`, `20` | Connections of each network. |
| `rate_limit.messages` | on, `60`, `100` | Messages of each network. |
| `rate_limit.sender_domains` | off, `60`, `100` | Messages of each sender domain. |
| `rate_limit.sender_domains.exceptions` | | Domains with a limit of their own. |

Each limit has the keys `enabled`, `per_minute` and `burst`. A sender can send `burst` messages at one time, and then `per_minute` messages each minute:

```toml
[rate_limit.sender_domains]
enabled = true
per_minute = 10
burst = 50

[rate_limit.sender_domains.exceptions]
"example.net" = { per_minute = 600, burst = 1000 }
```

- The limit for a domain counts only mail that passes SPF. Other mail can have a false sender, and it could use up the limit of a domain that did not send it. That mail counts only for its network.
- A domain and its subdomains share one limit. For a bounce, which has no sender, the domain is the one of the HELO name.
- A message counts at its first valid recipient. A message for recipients with [different destinations](#recipients-with-different-destinations) arrives in more than one transaction, and each one counts.
- The counts are in memory. A restart sets them to zero.

### rspamd

[rspamd](https://rspamd.com) is a spam filter that runs as a service of its own. If `filter.rspamd.action` is not `off`, the relay sends it each message that no other filter refused. Messages from `filter.trusted_networks` skip the scan.

| Action of rspamd | With `tag` | With `reject` |
|---|---|---|
| `reject` | Tag | Reject |
| `add header`, `rewrite subject`, `quarantine`, `discard` | Tag | Tag |
| `soft reject` | Relay | Temporary error |
| `no action`, `greylist` and each other action | Relay | Relay |

If rspamd does not answer, the message passes without the scan, and the relay writes a warning to the log. `mxgate -check` also makes sure that rspamd answers.

rspamd refuses a request with large headers. The relay therefore gives it only the first 100 recipients of a message.

1. Install rspamd on the host of the relay. Its [quick start](https://docs.rspamd.com/tutorials/quickstart) gives the steps.
2. Run a DNS resolver on the host, because rspamd uses blocklists too.
3. Set `filter.rspamd.action` to `tag`, and restart the relay.
4. Read `rspamd_action`, `rspamd_score` and `rspamd_symbols` in the audit log for some weeks. Then decide if you want `reject`.

CAUTION: Use a plain `http` URL only for the same host or for a private network. The relay sends the whole message to that address.

The relay does not know which messages your users mark as spam. The Bayes filter of rspamd therefore learns nothing from them.

## Audit log

Each line is one record of `log/slog`, by default as a JSON object. `msg` holds the stage and the action, for example `message accepted`. `stage` is `connection`, `helo`, `sender`, `recipient` or `message`. `action` is one of these values:

| Action | Meaning |
|---|---|
| `accepted` | The destination took the message. |
| `rejected` | The sender got a permanent error. |
| `deferred` | The sender got a temporary error. |
| `failed` | The message did not arrive whole, or the relay had an internal error. |
| `aborted` | The sender stopped before the message. |

An event holds the addresses, the sender IP, the TLS version, the results of the checks, the verdict, the size, the SHA-256 and the `Message-ID`. After a scan, it holds the action, the score and the rules of rspamd. `upstream` is the destination: a server, `maildir:` with a path, or `command:` with a program. `upstream_reply` is its reply. For a `copy`, both hold all destinations. `id` is the same value as in the `Received` field. `session` is the same value as in the log lines of that connection, so you can find the lines that belong to an event.

This command shows what the relay rejected:

```sh
jq -c 'select(.action == "rejected") | {time, client_ip, sender, recipients, error}' audit.jsonl
```

The audit log holds no subject and no content. It does hold e-mail addresses and IP addresses, which are personal data in many countries.

## Monitoring

The relay can serve health checks and metrics over HTTP. This server is off by default:

```toml
[http]
listen = "127.0.0.1:9090"
```

CAUTION: Do not open this port to the internet. The server has no TLS and no password, and the metrics hold the names of your servers and the paths of your Maildirs.

| Path | Answer |
|---|---|
| `/livez` | `200` if the process answers. |
| `/readyz` | `200` if the relay takes connections and can write to `spool_dir`. Otherwise `503` with the reason, for example during a stop. |
| `/metrics` | The metrics for Prometheus. |

`/readyz` does not ask the upstream. If the upstream is not reachable, the sender gets a temporary error and tries again later. Use the metrics to find this fault.

| Metric | Labels | Description |
|---|---|---|
| `mxgate_upstream_duration_seconds` | `upstream`, `operation`, `outcome` | Histogram of the time of each operation with a destination. |
| `mxgate_connections_total` | `result` | Connections: `accepted`, `rate_limited`, or `over_limit` for `limits.max_connections`. |
| `mxgate_connections_open` | | Connections that are open now. |
| `mxgate_recipients_total` | `action` | Recipients, by the action of the [audit log](#audit-log). |
| `mxgate_messages_total` | `action` | Messages with at least one accepted recipient, by the action of the audit log. |
| `mxgate_message_size_bytes` | | Histogram of the size of the messages. |
| `mxgate_message_duration_seconds` | | Histogram of the time from the end of a message to its result. The sender waits for this time. |
| `mxgate_filter_matches_total` | `filter`, `action` | Matches of a filter: `tag`, `reject`, or `defer` for a temporary error. `filter` is the key in the configuration, such as `spf` or `tls.require`. A filter before the message counts each recipient. |
| `mxgate_check_duration_seconds` | `check` | Histogram of the time of each check: `reverse_dns`, `rbl`, `spf`, `dkim`, `dmarc` and `rspamd`. |
| `mxgate_check_results_total` | `check`, `result` | Results of the checks. `dkim` counts each signature. |
| `mxgate_client_tls_total` | `version`, `cipher` | Transactions of senders, by the TLS of the session. Both labels are `none` without encryption. |
| `mxgate_upstream_tls_total` | `upstream`, `version`, `cipher` | Sessions with other mail servers, by the TLS of the session. |
| `mxgate_audit_events_lost_total` | | Events that the relay did not write to the audit log. |
| `mxgate_build_info` | `version` | Always 1. |

The metrics of the Go runtime (`go_*`) and of the process (`process_*`) are there too.

The labels of `mxgate_upstream_duration_seconds` have these values:

- `upstream` is the server, `maildir:` with a path, or `command:` with a program. Only for `lookup`, it is the domain of a `forward`.
- `operation` is `lookup` (the MX records of a `forward`), `connect` (with EHLO and STARTTLS), `mail`, `rcpt` or `message`. A Maildir and a program have only `message`.
- `outcome` is `ok`, `rejected` for a permanent error, `deferred` for a temporary one, or `error` if there is no session or no answer.

These expressions show the errors of each upstream, and the time in which it takes 95% of the messages:

```promql
sum by (upstream, operation, outcome) (rate(mxgate_upstream_duration_seconds_count{outcome!="ok"}[5m]))

histogram_quantile(0.95, sum by (upstream, le) (rate(mxgate_upstream_duration_seconds_bucket{operation="message"}[5m])))
```

### Grafana

[`deploy/grafana/mxgate-dashboard.json`](deploy/grafana/mxgate-dashboard.json) is a dashboard with the results, the filters, the destinations, the checks and the encryption. Import it in Grafana under **Dashboards > New > Import**, and select your Prometheus data source at the top of the dashboard.

The bars and the times cover one hour or more, so they are also useful for a domain with little mail.

## Limits

- The relay is for incoming mail only. Send outgoing mail directly through your mail server.
- The relay does not offer `BINARYMIME`, because it sends each message to the upstream with `DATA`. A sender then sends the message in another form.
- The relay writes no ARC headers.

## Development

```sh
make build
make test
make lint
make docker
```

The tests need no network. They run the relay between a test client and a test server that stands for the upstream.

To report a fault or to send a change, read [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, read [SECURITY.md](SECURITY.md).

### Releases

[release-please](https://github.com/googleapis/release-please) reads the titles of the merged pull requests. It keeps a pull request for the next release, with the version, `CHANGELOG.md` and the image tag in `deploy/compose.yaml`. The merge of that pull request makes the tag, and the tag starts the workflow that publishes the image.

Before version 1.0, a breaking change increases the second number, such as `0.1.0` to `0.2.0`.

## License

[MIT](LICENSE)
