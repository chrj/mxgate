# Security policy

mxgate takes connections from the internet and reads mail from senders that you do not know. Reports of vulnerabilities are welcome.

## Report a vulnerability

CAUTION: Do not open a public issue or a pull request for a vulnerability. Other people can then use it before a fix is available.

1. Open the [**Security** tab](https://github.com/chrj/mxgate/security) of this repository.
2. Select **Report a vulnerability**. Only the maintainer can read the report.
3. Give the version (`mxgate -version`), the related part of the configuration, and the steps that show the fault.
4. Remove passwords, keys and the addresses of real people from the report.

A fix is part of a new release. The advisory gives credit to the reporter, unless the reporter does not want it.

## Supported versions

Only the latest release gets fixes.

## Examples

These faults are vulnerabilities:

- A sender uses the relay to send mail to a domain that is not in `domains`.
- A sender avoids a filter with the action `reject`, or forges a field that the relay adds.
- A message or a session stops the relay, or uses memory without a limit.
- A sender adds text of its own to a log line, a header field or the arguments of a program.

Spam that no filter matches is not a vulnerability.
