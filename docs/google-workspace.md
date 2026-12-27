# mxgate in front of Google Workspace

First install the relay with the steps in the [README](../README.md#installation). Send the mail of each domain to Google:

```toml
[destinations]
google = { smtp = ["smtp.google.com:25"] }

[routes]
"*@example.com" = { to = "google" }
```

Google [reserves](https://support.google.com/a/answer/33389) `abuse` and `postmaster`, so a user cannot have them as an alias. The relay can send this mail to a user, and you do not need a group for it:

```toml
"abuse@example.com" = { to = "google", recipient = "alice@example.com" }
"postmaster@example.com" = { to = "google", recipient = "alice@example.com" }
```

## Move your mail to the relay

Do these steps in this order. Mail continues to arrive during the move.

1. In the Google Admin console, open **Apps > Google Workspace > Gmail > Spam, Phishing and Malware**. Edit **Inbound gateway**.
2. Add the public IP addresses of the relay, IPv4 and IPv6.
3. Select **Automatically detect external IP**.
4. Select **Require TLS for connections from the email gateways listed above**.
5. Under **Message tagging**, enter `^X-MXGate-Verdict: spam` as the regular expression. Gmail then puts tagged messages in the spam folder.
6. Do not select **Reject all mail not from gateway IPs** yet.
7. Wait for the change. Google says that it can take 24 hours.
8. If the domain has an MTA-STS policy, add the name of the relay to it.
9. Send a test message directly to the relay. Then read its header in Gmail with **Show original**.
10. Change the MX record of the domain to the relay. Remove the MX records of Google.
11. Wait until the TTL of the old MX records ends. Then select **Reject all mail not from gateway IPs**.

CAUTION: Do step 11. Without it, a sender can connect directly to Google and avoid each filter of the relay.

CAUTION: Do not keep Google as a second MX. Spammers often use the MX with the lowest priority. If the relay is down, other servers keep their mail and try again, usually for some days.

## What Gmail does with the mail

- Gmail reads the address of the sender from the `Received` field of the relay. It does its SPF check on that address.
- Gmail [does not enforce the DMARC policy](https://knowledge.workspace.google.com/admin/gmail/advanced/set-up-an-inbound-mail-gateway) of the sender for mail from an inbound gateway. Keep `filter.dmarc` at `reject`, so that the relay enforces it.
