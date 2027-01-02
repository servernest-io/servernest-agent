# Security

This code runs on your server, partly as root, so we take reports about it seriously.

## Reporting a problem

Please report it privately, not in a public issue:

- on GitHub: the **Security** tab of this repository, then **Report a vulnerability**, or
- by email: security@servernest.io

Tell us what you found, how to reproduce it, and which agent version (`servernest-agent version`).

## What happens next

- We answer within 3 working days (Monday to Friday, CET).
- We tell you what we plan to do and roughly when.
- A fix reaches servers with an agent release; we say in the release notes what it fixes, and credit you
  if you want.

Please give us a reasonable time to ship the fix before you publish details. We have no bug bounty yet, so we
can't pay for reports.

## What's in scope

This repository: the agent, the root helper, the installer and the packaging. Problems in the ServerNest
dashboard or API can go to the same address.
