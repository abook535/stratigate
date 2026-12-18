# Security

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately
through GitHub: the **Security** tab of this repository, then **Report a
vulnerability**. Say what you found, how to reproduce it, and what an attacker
could do with it.

Problems in the policy language or its engine (what a policy allows or refuses)
belong to TMSPL: https://github.com/abook535/tmspl

## What to know before you deploy

- **A gateway with no key configured is open.** It accepts any client that can
  reach it. Set keys (`STRATIGATE_AUTH_TOKEN` or `STRATIGATE_AUTH_TOKEN_FILE`,
  or a profile's own; see "Configuration" in the README), and do not expose an
  open gateway beyond a machine or network you control.
- **The gateway holds what its upstreams return.** Each call's real arguments
  and result are recorded, so the policy can judge later calls on them, even
  where the policy hides values from the model. Treat the gateway's database
  and its state directory as sensitive.
- **An upstream's own dispatcher is blocked by default.** A tool that chooses
  its action from its arguments (for example `call_tool` with a tool name) lets
  a model reach operations the policy never names. It is refused unless the
  operator allows it, and a policy cannot yet see through it.
- **A control-plane address must be https** when it is another machine, unless
  that is overridden on purpose. Over plain http whoever controls the
  connection can change the policy the gateway enforces.
