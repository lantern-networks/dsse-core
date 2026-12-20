# Overview

**Overview** is the first screen a tenant's administrator sees after signing in. It shows, on one page, the
state of the tenant's devices and their traffic, and of the deployment that serves them. Nothing is changed
here; the tiles and links take you to the screen where you act.

**24h**, **7d** and **30d** at the top right choose the period for **Decisions**, **Deny rate**, **Decision
mix**, **Top deny reasons**, **Activity**, and the decisions and AI traffic in **Connectors**. **7d** is chosen
when the Console opens. **Usage & quota** covers the current month, counted in UTC. Everything else shows the
state now.

## The status line

The line under the title has a coloured dot for each part of the deployment: green when it is working, amber
when it is degraded or partly behind, red when it is failing, grey when it is not set up on this deployment.

| Item | Meaning |
|---|---|
| **Usage metering** | Whether usage is being recorded. |
| **Admin sign-in** | Whether the store behind administrators' sign-in is working. |
| **Activity store** | Whether the store that keeps the logs is working. |
| **Config in effect** | Whether every DSSE Edge holds the current configuration. **behind** counts the DSSE Edges that do not yet. |
| **2 Edges · 1 region**, for example | How many DSSE Edges (the servers your devices connect through) are reporting, and in how many regions. **behind** is added when some lack the current configuration. |

## The five tiles

| Tile | Meaning |
|---|---|
| **Devices** | The tenant's enrolled devices; connectors are not counted. The bar shows them by state, as in the **Devices** panel below, and the line under it how many are steering and how many have failed open. Select the tile to open **Devices**. |
| **Connectors** | The tenant's connectors that are online, out of those registered. Select the tile to open **Sites**. |
| **Policies** | The number of rules and built-in policies that decide this tenant's traffic. A rule counts once, however many destinations it names. |
| **Decisions** | The tenant's access decisions in the period. |
| **Deny rate** | The share of those decisions that denied the connection, with the number denied under it: green below 5%, amber from 5%, red from 15%. |

## The panels

- **Devices · endpoint fleet**: how many devices are **Steering**, **Fail-open engaged**, **Not reporting (set
  to pass traffic)**, **Not reporting** or **Blocked** (blocked on **Devices**), and, when a device is in one,
  **Blocked (dark)**, **Captive onboarding**, **Stopped**, **Agent error** or **Unknown**; the share with disk
  encryption and with the firewall on, among the devices that report it; their risk; their operating system;
  and how many are reporting. Each device is counted in the state the **Devices** screen shows for it. **Not
  reporting** counts the devices that have not reported for five minutes or never have, except those whose last
  report said they are set to fail open when they cannot reach the DSSE Edge: they are counted under **Not
  reporting (set to pass traffic)**, as their traffic may be going out directly, uninspected. Select a state, in
  the list or the bar, to open **Devices** showing only the devices in it. The link at the top right of the panel
  opens **Devices**.
- **Decision mix** and **Top deny reasons**: the allowed, denied and sign-in-required (**Step-up**) decisions,
  split **By actor** and **By service**; the most frequent reasons for a deny; and under **Top denied
  policies**, the rules that denied most, by name. The **Connector Access** rules are counted together, as
  **Connector-access rules**.
- **Activity**: the tenant's events, users and destinations over the period.
- **Configuration reach**: for each region, whether its DSSE Edges hold the latest configuration: **In
  effect**, **Catching up**, **Nothing applied** or **Error**. The badge shows the worst state among the
  region's DSSE Edges; with more than one DSSE Edge, a line says how many are in effect.
- **Your tenant** and **Regions**: the tenant's plan, home region, status and configuration version, and the
  regions it uses (**primary** is the home region; **allowed** are the others it may use).
- **Edges by region**: the deployment's DSSE Edges in each region, counted by configuration state.
- **Connectors**: each of the tenant's connectors with its region, its **Tunnel** (**up**, **down** or **not
  reported**), its **Last heartbeat** and its number of **Network routes**; beside them, the tenant's
  decisions and AI traffic (sent ↑, received ↓) in the period.
- **Usage & quota**: up to six meters, each with the amount used against the amount the plan includes. The note
  under each gives the share of the plan used (**40% of plan**, for example), **approaching cap** from 85%, or
  **no cap** when the plan sets none.

## Notes

- An operator who has entered this tenant sees the same screen, about this tenant.
- An operator who has not entered a tenant has a different **Overview**: the operator's own home.

## More

- [Troubleshooting](../troubleshooting.md#traffic-policy-and-audit): what to check when traffic, policy or audit
  does not behave as expected.
- [Sites](sites.md): the sites and connectors counted here.
