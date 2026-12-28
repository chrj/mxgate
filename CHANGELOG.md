# Changelog

## 0.1.0 (2026-12-28)


### ⚠ BREAKING CHANGES

* set the action and the stage of each blocklist ([#20](https://github.com/chrj/mxgate/issues/20))
* limit the messages of each network and each sender domain ([#19](https://github.com/chrj/mxgate/issues/19))
* select the addresses for incoming and outgoing mail ([#16](https://github.com/chrj/mxgate/issues/16))
* replace the upstream with routes and named destinations ([#12](https://github.com/chrj/mxgate/issues/12))
* The binary, the systemd unit and the default paths have new names. The default of headers.prefix is now X-MXGate-.
* read the configuration from a TOML file ([#4](https://github.com/chrj/mxgate/issues/4))

### Features

* add a Grafana dashboard ([#17](https://github.com/chrj/mxgate/issues/17)) ([19da8c9](https://github.com/chrj/mxgate/commit/19da8c9f9ee5d1916b30a641335b46a55efdba48))
* add health checks and Prometheus metrics ([#11](https://github.com/chrj/mxgate/issues/11)) ([2f3483e](https://github.com/chrj/mxgate/commit/2f3483e106d36df8c2ac0fcfa7f219745dd6dc42))
* allow patterns in the addresses of the routes ([#9](https://github.com/chrj/mxgate/issues/9)) ([2a4bca6](https://github.com/chrj/mxgate/commit/2a4bca64dbb93a6f6d55c7d2a2a825d615025e57))
* copy a message to more than one route ([#10](https://github.com/chrj/mxgate/issues/10)) ([ba7f4c5](https://github.com/chrj/mxgate/commit/ba7f4c5f6bd0b5fbd0878ca3134a01e6f4cb4cd9))
* give each mailbox its own destination ([#8](https://github.com/chrj/mxgate/issues/8)) ([c4e9918](https://github.com/chrj/mxgate/commit/c4e9918e2dd73691c1e2eedaf375f0743b0705a9))
* let a route replace the recipient ([#15](https://github.com/chrj/mxgate/issues/15)) ([9ed440d](https://github.com/chrj/mxgate/commit/9ed440df78a9ce6cb57b0db139e6cea4e8c6fa33))
* limit the messages of each network and each sender domain ([#19](https://github.com/chrj/mxgate/issues/19)) ([e4e08a6](https://github.com/chrj/mxgate/commit/e4e08a68eb38fe29ed6d7059b850b5add1dc2cf1))
* log each connection from a listed address ([#18](https://github.com/chrj/mxgate/issues/18)) ([3454179](https://github.com/chrj/mxgate/commit/3454179e6627a02e6102162e15413193238cbfdd))
* read the configuration from a TOML file ([#4](https://github.com/chrj/mxgate/issues/4)) ([18a02c3](https://github.com/chrj/mxgate/commit/18a02c3c2f7f1b794150b62b09447f58afef0acb))
* refuse unknown mailboxes from a list ([#6](https://github.com/chrj/mxgate/issues/6)) ([4f1b38b](https://github.com/chrj/mxgate/commit/4f1b38b8c980ddea3903aba3d911dc948d8ee162))
* relay incoming mail to Google Workspace with filters and an audit log ([b5d599a](https://github.com/chrj/mxgate/commit/b5d599a8d23aa4a66c86570acc16c0baa8254f39))
* rename the relay to mxgate and require an upstream ([#7](https://github.com/chrj/mxgate/issues/7)) ([f920060](https://github.com/chrj/mxgate/commit/f9200603fd99daa27141bfa04002ff127e2db6a1))
* replace the upstream with routes and named destinations ([#12](https://github.com/chrj/mxgate/issues/12)) ([3dd5e36](https://github.com/chrj/mxgate/commit/3dd5e36de470ca8d856df6b014aa3c814f968074))
* require TLS for some senders, recipients and destinations ([#13](https://github.com/chrj/mxgate/issues/13)) ([5c5e114](https://github.com/chrj/mxgate/commit/5c5e114a99ef6313f6244cf52984a88350e86c7d))
* scan messages with rspamd ([#5](https://github.com/chrj/mxgate/issues/5)) ([90f740c](https://github.com/chrj/mxgate/commit/90f740c2ccf140dcfd9752dd711078852a4d9afa))
* select the addresses for incoming and outgoing mail ([#16](https://github.com/chrj/mxgate/issues/16)) ([8b982fa](https://github.com/chrj/mxgate/commit/8b982faab120f364b667dfe1cf1331ab11ab46e3))
* set the action and the stage of each blocklist ([#20](https://github.com/chrj/mxgate/issues/20)) ([54d33df](https://github.com/chrj/mxgate/commit/54d33df27df31cfb780501745de709922f51bd3f))


### Bug Fixes

* read the version from the build information ([#22](https://github.com/chrj/mxgate/issues/22)) ([2323e51](https://github.com/chrj/mxgate/commit/2323e51dcb696f8a978e2de9fbcbd767d0743b74))
* refuse block list entries that never match, and match international domains ([#14](https://github.com/chrj/mxgate/issues/14)) ([536a557](https://github.com/chrj/mxgate/commit/536a5570de929e04408f39e133c4a02e58e31625))


### Documentation

* add a security policy, contribution notes and complete installation steps ([#23](https://github.com/chrj/mxgate/issues/23)) ([1d251e9](https://github.com/chrj/mxgate/commit/1d251e9ec62b6eb20ee71576b6931607bc195441))
* describe the service as a filtering MX proxy ([#21](https://github.com/chrj/mxgate/issues/21)) ([5a207e0](https://github.com/chrj/mxgate/commit/5a207e0a8df3e58429006efc6b2e530b4ec51f65))
