-- The hot store's database. Applied on first boot by the ClickHouse image's /docker-entrypoint-initdb.d hook.
--
-- ★★★ THE TABLES ARE THE CONTROL PLANE'S TO CREATE (hotstore/clickhouse_replication.go). Every machine that
-- holds the deployment's state keeps one replicated table between them, and a replicated table cannot be
-- created until a majority of the log store's Keeper members is running. The machines of a deployment start
-- one at a time, so a first-boot script would fail on the first one. The control plane creates the tables —
-- local ones while the majority is not there yet, so records are kept from the first minute — and moves a
-- local table into the replicated one once it is.
CREATE DATABASE IF NOT EXISTS dsse;
