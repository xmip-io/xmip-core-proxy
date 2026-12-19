# xmip-core-proxy

The proxy settings an environment declares for a cluster, and every crossing
its nodes make judged within them, reach or accept (ADR-0079; the owner,
2026-12-09: *Xmip may reach, but firewall and proxy settings make the rules
for reach of Xmip*, and *Reach or accept*). A module of its own rather than
a part of the proxy library or `xmip-core-configure` (the owner, 2026-12-09:
*Prefer repos, modules instead of baking things into an existing module or
repo where functionality, enums or objects does not belong*).

## What it holds

- **The settings' file.** On machines a node reads its machine's own
  settings as it starts. A cluster's file can name a file that stands in for
  them, as the firewall's does: `[environment] proxy`, a path relative to
  itself, read from beside it (`beside`, `Proxies::read`). `[nodes.<name>]`
  sets each node's settings in the environment's own names (`https_proxy`,
  `no_proxy`, …); `[[forward]]` names each forward proxy by the host the
  settings name it by and the far ends it bars; `[[reverse]]` each reverse
  proxy in front of nodes, where it connects from and how it tells whom a
  connection is for. `Proxies::agrees` holds the nodes it names to the
  cluster's file.
- **Each crossing judged** (`judged`), every one `xfirewall::crossings`
  lists. Reach: *reached through* a proxy, *blocked* by it, *bypassing* it,
  *reached directly*, or *not through its proxy* where the node's `[proxy]`
  lets past what the infrastructure puts through one. Accept: *accepted
  through* a trusted proxy, *accepted from an untrusted proxy*, *accepted
  directly*; and each trusted proxy nothing stands in front of its node as,
  *trusted, unused*. Each says who said the settings and why.
- **A crossing probed** (`probed`, through the proxy its settings put it
  through, and `probe`): the proxy reached, the tunnel opened, and, where
  the crossing speaks TLS, the far end's certificate held to the anchors it
  is to reach, or the operating system's trust store where none are handed
  in; an inspecting proxy's certificate is another's. A crossing names no
  far end's port yet, so the tunnel is asked for the port a crossing names
  or its protocol's own (`port`; open problem 478).

The Permission, Firewall & Proxy Quest in `xmip-core-report` presents it beside what
the firewall declares, one row a crossing, composed by the runtime (ADR-0072,
amendment 2026-12-10).
The Reference Environment's file names its stand-in,
`test/core/system-test/configuration/Common Recommended Environment.proxy`,
and the System Tests run its forward proxies as processes and probe through
them.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
