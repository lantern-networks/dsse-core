#!/bin/sh
# The deployment's ClickHouse on this machine, and its member of the log store that every machine holding the
# deployment's state shares. Written by dsse-install beside docker-compose.yml.
#
# Every machine with a database runs a ClickHouse. Without this, each kept the records that arrived while its
# control plane led, and a log query, a retention sweep or a deletion reached only that machine's share. With
# it, a Keeper on each of those machines coordinates one replicated table across them; the control plane
# creates that table, or moves a local one into it (hotstore.EnsureReplicated).
#
#   dsse-clickhouse-entrypoint server   ClickHouse, a replica of the log store
#   dsse-clickhouse-entrypoint keeper   this machine's Keeper member
#
# ★ THE KEEPER IS ITS OWN PROCESS. Built into the server, a Keeper that cannot reach a majority holds the whole
# server at startup (measured: no port opened while the other members were not yet built), so the first
# machine of a deployment could not even keep its records locally. Apart, the server always starts, and only
# the replicated table waits for the majority.
#
#   DSSE_LOG_STORE_MEMBERS  id=host,...  every member, the same list on every machine
#   DSSE_LOG_STORE_ID       this machine's id in that list
#   DSSE_LOG_STORE_REPLICA  this machine's replica name
#   DSSE_LOG_STORE_HOST     the name the other members reach this machine by
#   DSSE_LOG_STORE_KEEPER   where this machine's server reaches its Keeper (default dsse-log-keeper)
#
# The members present the consensus store's member certificates to each other, and replicas also authenticate
# with the store's password. An empty member list leaves ClickHouse without a Keeper: its store stays local,
# and the keeper mode waits without doing anything.
set -eu

mode=${1:-server}
[ $# -gt 0 ] && shift
conf=/etc/clickhouse-server/config.d/dsse-log-store.xml
keeper_conf=/run/dsse-log-store-tls/keeper.xml
tls=/run/dsse-log-store-tls

if [ -z "${DSSE_LOG_STORE_MEMBERS:-}" ]; then
	if [ "$mode" = keeper ]; then
		echo "dsse-log-store: no log store members are configured; this machine's store is local and needs no Keeper"
		exec sleep 2147483647
	fi
	rm -f "$conf"
	exec /entrypoint.sh "$@"
fi
: "${DSSE_LOG_STORE_ID:?set DSSE_LOG_STORE_ID to this machine's id in DSSE_LOG_STORE_MEMBERS}"
: "${DSSE_LOG_STORE_REPLICA:?set DSSE_LOG_STORE_REPLICA to this machine's replica name}"
: "${DSSE_LOG_STORE_HOST:?set DSSE_LOG_STORE_HOST to the name the other members reach this machine by}"

for f in store-ca.pem store-member.pem store-member-key.pem; do
	if [ ! -s "/deployment/$f" ]; then
		echo "dsse-log-store: /deployment/$f is missing or empty; the log store's members cannot authenticate each other" >&2
		exit 1
	fi
done
# The key is readable only by the installer's user on the host; ClickHouse runs as its own user.
mkdir -p "$tls"
cp /deployment/store-ca.pem "$tls/ca.pem"
cp /deployment/store-member.pem "$tls/member.pem"
cp /deployment/store-member-key.pem "$tls/member-key.pem"
chown -R clickhouse:clickhouse "$tls"
chmod 0700 "$tls"
chmod 0644 "$tls/ca.pem" "$tls/member.pem"
chmod 0600 "$tls/member-key.pem"

# A renewed member certificate is read while running. The deployment renews store-member.pem in place, years
# before it ends; the copy above is made once, at start. The deployment's file is looked at again here: when it
# differs from the copy, the copy is rewritten in place (same owner and mode) and the configuration file is
# touched. ClickHouse and its Keeper read their certificate again when their configuration changes, with no
# restart and no connection dropped.
watch_member_certificate() {
	while sleep "${DSSE_LOG_STORE_CERTIFICATE_LOOK_SECONDS:-3600}"; do
		if [ -s /deployment/store-member.pem ] && ! cmp -s /deployment/store-member.pem "$tls/member.pem"; then
			if cat /deployment/store-member.pem >"$tls/member.pem" && touch "$1"; then
				echo "dsse-log-store: the member certificate was renewed; it is read again without a restart"
			fi
		fi
	done
}

servers=""
self=""
seen=" "
old_ifs=$IFS
IFS=,
for m in $DSSE_LOG_STORE_MEMBERS; do
	id=${m%%=*}
	host=${m#*=}
	case "$id" in
	'' | *[!0-9]*)
		echo "dsse-log-store: member '$m' has no numeric id" >&2
		exit 1
		;;
	esac
	if [ -z "$host" ] || [ "$host" = "$m" ]; then
		echo "dsse-log-store: member '$m' has no host" >&2
		exit 1
	fi
	case "$seen" in
	*" $id "*)
		echo "dsse-log-store: id $id appears twice in DSSE_LOG_STORE_MEMBERS" >&2
		exit 1
		;;
	esac
	seen="$seen$id "
	[ "$id" = "$DSSE_LOG_STORE_ID" ] && self=1
	servers="$servers
      <server><id>$id</id><hostname>$host</hostname><port>19234</port></server>"
done
IFS=$old_ifs
if [ -z "$self" ]; then
	echo "dsse-log-store: this machine's id $DSSE_LOG_STORE_ID is not in DSSE_LOG_STORE_MEMBERS" >&2
	exit 1
fi

if [ "$mode" = keeper ]; then
	mkdir -p /var/lib/clickhouse-keeper
	chown clickhouse:clickhouse /var/lib/clickhouse-keeper
	cat >"$keeper_conf" <<XML
<clickhouse>
  <logger><level>warning</level><console>1</console></logger>
  <!-- Both families, as the image's own server configuration listens: the deployment's Compose network is
       dual-stack and the service name resolves to its IPv6 address first (measured: IPv4 alone refused). -->
  <listen_host>::</listen_host>
  <listen_host>0.0.0.0</listen_host>
  <listen_try>1</listen_try>
  <keeper_server>
    <tcp_port_secure>19281</tcp_port_secure>
    <server_id>$DSSE_LOG_STORE_ID</server_id>
    <log_storage_path>/var/lib/clickhouse-keeper/log</log_storage_path>
    <snapshot_storage_path>/var/lib/clickhouse-keeper/snapshots</snapshot_storage_path>
    <raft_configuration>
      <secure>true</secure>$servers
    </raft_configuration>
  </keeper_server>
  <openSSL>
    <server>
      <certificateFile>$tls/member.pem</certificateFile>
      <privateKeyFile>$tls/member-key.pem</privateKeyFile>
      <caConfig>$tls/ca.pem</caConfig>
      <verificationMode>strict</verificationMode>
      <loadDefaultCAFile>false</loadDefaultCAFile>
      <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols>
    </server>
    <client>
      <certificateFile>$tls/member.pem</certificateFile>
      <privateKeyFile>$tls/member-key.pem</privateKeyFile>
      <caConfig>$tls/ca.pem</caConfig>
      <verificationMode>strict</verificationMode>
      <loadDefaultCAFile>false</loadDefaultCAFile>
      <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols>
      <invalidCertificateHandler><name>RejectCertificateHandler</name></invalidCertificateHandler>
    </client>
  </openSSL>
</clickhouse>
XML
	chown clickhouse:clickhouse "$keeper_conf"
	watch_member_certificate "$keeper_conf" &
	exec clickhouse su clickhouse:clickhouse clickhouse-keeper --config-file="$keeper_conf"
fi

cat >"$conf" <<XML
<clickhouse>
  <interserver_http_port remove="1"/>
  <interserver_https_port>19010</interserver_https_port>
  <!-- The HTTPS port takes its advertised name from interserver_https_host; with the HTTP one alone each
       replica advertised its container id, which no other machine resolves (measured on three regions). -->
  <interserver_http_host>$DSSE_LOG_STORE_HOST</interserver_http_host>
  <interserver_https_host>$DSSE_LOG_STORE_HOST</interserver_https_host>
  <interserver_http_credentials>
    <user>dsse_replication</user>
    <password from_env="CLICKHOUSE_PASSWORD"/>
  </interserver_http_credentials>
  <macros><replica>$DSSE_LOG_STORE_REPLICA</replica></macros>
  <zookeeper>
    <node><host>${DSSE_LOG_STORE_KEEPER:-dsse-log-keeper}</host><port>19281</port><secure>1</secure></node>
  </zookeeper>
  <openSSL>
    <server>
      <certificateFile>$tls/member.pem</certificateFile>
      <privateKeyFile>$tls/member-key.pem</privateKeyFile>
      <caConfig>$tls/ca.pem</caConfig>
      <verificationMode>strict</verificationMode>
      <loadDefaultCAFile>false</loadDefaultCAFile>
      <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols>
    </server>
    <client>
      <certificateFile>$tls/member.pem</certificateFile>
      <privateKeyFile>$tls/member-key.pem</privateKeyFile>
      <caConfig>$tls/ca.pem</caConfig>
      <verificationMode>strict</verificationMode>
      <loadDefaultCAFile>false</loadDefaultCAFile>
      <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols>
      <invalidCertificateHandler><name>RejectCertificateHandler</name></invalidCertificateHandler>
    </client>
  </openSSL>
</clickhouse>
XML
chown clickhouse:clickhouse "$conf"
watch_member_certificate "$conf" &
exec /entrypoint.sh "$@"
