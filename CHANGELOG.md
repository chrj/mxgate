# Changelog

## [0.2.2](https://github.com/chrj/mxgate/compare/v0.2.1...v0.2.2) (2026-12-31)


### Bug Fixes

* log the session ID with each line and update smtpd to v2.13.0 ([#37](https://github.com/chrj/mxgate/issues/37)) ([66a1324](https://github.com/chrj/mxgate/commit/66a1324483c4b9da3e77599c3ecb129bb8c7a0f6))

## [0.2.1](https://github.com/chrj/mxgate/compare/v0.2.0...v0.2.1) (2026-12-30)


### Bug Fixes

* send no TLS session tickets to senders ([#35](https://github.com/chrj/mxgate/issues/35)) ([998fc37](https://github.com/chrj/mxgate/commit/998fc3717dc64ee9d24d3b9e620a5c7890a6da5d))

## [0.2.0](https://github.com/chrj/mxgate/compare/v0.1.1...v0.2.0) (2026-12-30)


### Features

* let messages in progress finish at a stop ([#33](https://github.com/chrj/mxgate/issues/33)) ([9bed831](https://github.com/chrj/mxgate/commit/9bed831c70a7b7fa90f5d91be9c869851d2f263a))
* name mxgate in the default greeting ([#29](https://github.com/chrj/mxgate/issues/29)) ([a902116](https://github.com/chrj/mxgate/commit/a902116e7146493ce8e1609622a5c975fa38a046))

## [0.1.1](https://github.com/chrj/mxgate/compare/v0.1.0...v0.1.1) (2026-12-28)


### Documentation

* run the container with Docker Compose ([#26](https://github.com/chrj/mxgate/issues/26)) ([e4fbdf6](https://github.com/chrj/mxgate/commit/e4fbdf6822af57c329d6bb72c995196e6fb10e0b))
* show filtering and rewriting in the README diagram ([#27](https://github.com/chrj/mxgate/issues/27)) ([b623a02](https://github.com/chrj/mxgate/commit/b623a0251a9b0f0bf7631439d3a5373d757143cc))

## 0.1.0 (2026-12-28)

The first release of mxgate, an MX server that filters the incoming mail of your domains and relays it to your mail server.

### Features

* **Filters:** SPF, DMARC with DKIM, DNS blocklists, reverse DNS, blocked addresses and networks, header rules, and a content scan with rspamd. Most filters can reject a message, tag it as spam, or be off.
* **Blocklists:** each list has its own action, and its own stage of the SMTP session. A route can use a different policy.
* **Rate limits:** for each client network and for each sender domain that passes SPF.
* **Routes:** each domain, mailbox or address pattern can have its own destination: a mail server, a Maildir, a program, or another address. A route can also copy a message to more destinations.
* **Unknown recipients:** the relay refuses unknown domains and mailboxes before it takes the message.
* **Encryption:** STARTTLS in each direction. You can require TLS for all clients, or for some senders, recipients and destinations.
* **No queue:** the sender gets the answer of your mail server in the same session, so the relay sends no bounces.
* **Logs and metrics:** an audit log with one record for each decision, health checks, Prometheus metrics, and a Grafana dashboard.
* **Container image:** `ghcr.io/chrj/mxgate` for `linux/amd64`, `linux/arm64` and `linux/arm/v7`, with signed attestations for the source and the SBOM.
