# Redundancy and failure

This page explains what a deployment keeps working through, and why, component by component.
It describes the generated deployments of this release. The installer's `-verify` checks
several of these properties on a running deployment; where it does, the check is named.

## What counts

Redundancy is counted in **places that hold a vote**, not in machines. A place is a machine
that holds the deployment's state (its consensus store member, database member, log store
member and control plane), in a failure domain of its own: another Region, or another
availability zone. Several machines in one failure domain are one place.

| Places that hold state | What the deployment survives |
|---|---|
| 1 | Nothing: losing that place stops administration, enrolment and the log store |
| 2 | Nothing more than one place: a majority of two is two, so losing either stops the same things |
| 3 | The loss of any one place |
| 5 | The loss of any two places |

Machines that run only Edges hold no vote and can be added anywhere. A Region without state
depends on the Regions that have it.

`-verify` asks the consensus store how many voting members it has and in how many places
("the consensus store spans places"). A single-machine deployment reports its lack of
redundancy as its shape, not as a failure.

## The layouts

| Layout | Places holding state | Database replication |
|---|---|---|
| One machine (`-up -deployment … -address …`, or `single-region.json`) | 1 | None (one member) |
| Three Regions, one machine each (`three-regions.json`) | 3 | Streaming, quorum synchronous |
| One Region, three nodes (`one-region-three-independent-entries.json`) | 3, when the nodes are in separate failure domains | Streaming, quorum synchronous |
| Three Regions with dedicated Edges (`three-regions-multi-edge.json`) | 3 | Streaming, quorum synchronous |
| One Region with dedicated Edges (`one-region-multi-edge.json`) | 1 (the control-plane machine) | None (one member) |

With quorum synchronous replication (`synchronous_mode=quorum`, strict, one synchronous copy),
the primary answers a write once **any one** of its replicas has it. A write that was answered
is therefore on another place when the primary's place is lost, and losing one replica does not
stop writes: the other answers. When no replica answers at all, writes wait rather than being
answered on a lone copy. `-verify` reads this from Patroni ("each database write waits for a
copy in another place"), and `-upgrade` sets it on a deployment installed by an earlier release.

The cost is time. Each write waits for one round trip between the primary and its nearest
replica: on the acceptance deployment, about 4 ms between availability zones and about 104 ms
between Regions 100 ms apart, against 1.5 ms when replication did not wait. While a write waits
it keeps its row locks, so writes to the same rows queue behind one another; between Regions
100 ms apart, that is about ten writes a second to any one row. Enforcement and the log store do
not write to the database, so they do not wait; administrative changes, first-time enrolment and
recorded sign-in results do.

## The parts and how each is kept

### The consensus store (etcd)

Each place that holds state runs one etcd member. The store decides one thing for the rest
of the deployment: which database member is the primary. Its members speak TLS to each other
and to their clients, with certificates from the store's own authority, which nothing outside
the state-bearing machines holds.

The store is built one member at a time. The founding machine starts a cluster of one. Each
later place is added as a **learner**: it receives a copy and has no vote, so adding it cannot
take away the majority of the members already there. Once it has caught up, it is promoted to
a voting member (the server refuses a promotion before that; wait and run it again). The
install order prints both commands. Redundancy arrives with the third voting member, not the
second.

A decision needs a majority of the voting members. While a majority is running, losing the
others changes nothing the store decides. Without a majority, the store makes no decision.

### The database (PostgreSQL with Patroni)

Each place that holds state runs one database member. One is the primary; the others stream
from it. Patroni on each member holds the primary's role through a lease in the consensus
store. When the primary's place is lost, Patroni promotes a replica once the lease expires.
When the consensus store has no majority, no member can hold the lease, and the primary stops
accepting writes.

In a deployment with three places the lease lasts 20 seconds (Patroni's `ttl`, and the
shortest Patroni keeps; `loop_wait` and `retry_timeout` are 5). A primary whose machine is lost without warning is replaced once the
lease has run out, and a primary that cannot reach the consensus store for 5 seconds stops
accepting writes and is replaced the same way. `-upgrade` sets these values on a deployment
installed by an earlier release.

The database also notices a client whose machine has gone: it asks a connection that has been
silent for 5 seconds whether the other side is there, and closes it after 11 seconds without
an answer (`tcp_keepalives_idle`, `tcp_keepalives_interval`, `tcp_keepalives_count` and
`tcp_user_timeout`; each can be raised in `deployment.env` with `DSSE_PG_TCP_KEEPALIVES_IDLE`,
`DSSE_PG_TCP_KEEPALIVES_INTERVAL`, `DSSE_PG_TCP_KEEPALIVES_COUNT` and
`DSSE_PG_TCP_USER_TIMEOUT_MS`).

Control planes list every database member and connect to whichever accepts writes, so they
follow a promotion without being reconfigured.

### The control plane

Every place that holds state runs a control plane. **One of them leads the whole
deployment.** The leader holds a PostgreSQL advisory lock on a connection to the primary;
the others try for it every 3 seconds. When the leader stops, or the primary moves and the
leader's connection is closed, the lock is released and another control plane takes it. When
the leader's machine is lost without warning, the primary closes its connection as described
above, and the lock is released with it.

Only the leader accepts administrative changes and runs the deployment's background jobs, such
as retention and manual log deletion. The doors route the administration and
authority names to the leader by asking each control plane `GET /leader`. A control plane
that does not lead refuses administrative changes and says that it does not lead. A door checks
every 2 seconds, so it follows a new leader within a few seconds. While no control plane
leads anywhere, a door answers the administration names with HTTP 503 and the reason.

Administrative changes and the configuration the Edges fetch take turns. The configuration is
put together while no administrative change is being made, and a change that arrives meanwhile
waits for it, so a steady stream of changes does not keep the Edges from receiving them.

### The log store (ClickHouse)

Every place that holds state runs a ClickHouse server and a Keeper member (`dsse-log-keeper`).
Their members are the same places as the consensus store's, so the log store loses its
majority exactly when the consensus store does. The records are one replicated table: every
place holds every record, a query is answered from all of them wherever it is asked, and a
retention deletion or a manual deletion reaches every copy. See [Audit and data](audit-and-data.md).

- One place away: writes and reads continue. The place catches up when it returns, including
  the deletions made while it was away.
- No majority: no new record is written to the log store; the stores still answer queries.
  Each control plane keeps up to 64,000 records it could not write and writes them once a
  majority runs again; beyond that, the oldest are left out of the log store and remain in that
  control plane's own record files. Edges keep their records in their own bounded spool.

### Edges

An Edge holds no vote and keeps nothing the deployment depends on. It takes its configuration
from the leader, finding it by asking each Region's control plane `GET /leader`. While no
control plane answers, it keeps enforcing the configuration it last applied. A first-time
enrolment needs a control plane and waits for one; devices already enrolled keep working.

What an Edge records is written to its own disk first and then shipped. Records that only need
storing go to a control plane in the Edge's own Region; records that change the control
plane's state go to the leader. While neither is reachable, the Edge keeps them in a durable,
bounded spool and sends them later; when the spool is full, the oldest records are left on the
Edge's disk only, and the Edge says so.

### Doors and devices

Each Region has one door on 443. Devices receive a signed map of the Regions their organization
may use; no part of the deployment depends on DNS changing to fail over. Whether a device moves
to another Region when its own is unreachable depends on its profile's region failover setting
and its platform; see the [Windows agent](windows-agent.md) and [macOS agent](macos-agent.md)
pages. A device that does not move is unprotected by the other Regions while its own is down.

## When something fails

For a deployment with three places holding state:

| What happens | Administration and enrolment | Enforcement | Logs |
|---|---|---|---|
| One place stops | Continue; if the lost place held the primary or the leader, after a replica is promoted and another control plane takes the lock. No write that was answered is lost | Continues in the other Regions; that Region's devices depend on their region failover setting | Continue on the other places; the stopped place catches up when it returns |
| Two places stop | Stop: no majority for the consensus store, so no database primary and no leader | Continues on the configuration each Edge last applied | Kept in spools; written once a majority runs again |
| The leader's control plane restarts | Paused until another control plane takes the lock | Continues | Continue |
| One machine is upgraded with `-upgrade` | Paused while its services are replaced, if it led | Its Region's devices reconnect when its Edge is back | Continue on the other places |

`-upgrade` replaces one machine at a time. Run it on the next machine only after the previous one
is back. On the acceptance deployments of 0.4.3, an Edge stopped serving for up to 25 seconds
while its machine was upgraded.

## What is not replicated here

- The cold archive is the operator's S3-compatible storage; its redundancy is that service's.
- Each Edge's local record files are that Edge's own; the log store holds the shipped copies.
- The deployment's authorities are kept on the founding machine (its `authority/` directory) and
  are not copied to the other machines. Losing the founding machine does not stop the
  deployment, but packing a machine again needs them: keep a protected copy.
