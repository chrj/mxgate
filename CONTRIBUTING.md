# Contributing

Reports of faults and pull requests are welcome. For a vulnerability, follow the [security policy](SECURITY.md).

## Report a fault

Open an issue with the version (`mxgate -version`), the related part of the configuration, and the log lines. Replace the addresses and the domains of real people with names such as `alice@example.com`.

## Before you write code

For a new feature, a new configuration key or a new dependency, open an issue first. mxgate stays small: it has no queue, no database and few dependencies. A spam filter of its own is not a goal, because [rspamd](https://rspamd.com) does that.

## Pull requests

1. Make one logical change in each pull request.
2. Add a test. For a fault, write the test first and make sure that it fails without the fix.
3. If you change a key, also change `README.md` and `config.example.toml`.
4. Run these commands:

   ```sh
   make test
   make lint
   ```

5. Start the title with a [conventional commit](https://www.conventionalcommits.org) type, such as `feat:` or `fix:`. Use `feat!:` if a configuration that worked before can stop working.

The tests use only the `testing` package of Go, and they need no network. Use only names and addresses for documentation in tests and examples, such as `example.com` and `192.0.2.1`.

`make lint` needs [golangci-lint](https://golangci-lint.run) version 2.
