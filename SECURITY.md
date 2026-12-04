# Security policy

## Supported versions

Breakwater has no release yet. Once releases exist, only the latest one gets
security fixes.

## Reporting a vulnerability

Do not open a public issue for a security problem.

Report it privately through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**. Include what
you found, how to reproduce it, and what an attacker could do with it.

Breakwater is maintained by volunteers. We aim to answer within seven days. There
is no bug bounty.

Issues we especially want to hear about:

- a way for an agent to run a tool or action that bypasses the policy engine
- a way to act outside the configured scope
- a way to edit or delete case file entries without detection
- a way to escape the sandbox or write to original evidence
- prompt injection through log data that changes what Breakwater allows

Problems in third-party tools such as Hayabusa or Zeek belong with those projects.
Tell us too if Breakwater makes the problem worse.

## Safe use

Breakwater can change systems. Use it only on systems you own or have written
permission to defend. Start in the included lab. Keep the autonomy level at
`observe` until you trust your setup. You are responsible for what your agent does.
