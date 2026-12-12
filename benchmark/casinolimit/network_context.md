# Network context

This is the asset inventory of the monitored network: what a network
security team knows about its own infrastructure. It does not describe any
activity on the network.

## Networks

The network has two internal subnets, connected through the host `bastion`.

| Subnet | Name |
| --- | --- |
| 10.35.{X}.0/24 | Network 1 (perimeter) |
| 10.135.{X}.0/24 | Network 2 (intranet) |

In each subnet, `.1` is the gateway and `.30` and `.31` are DHCP servers of
the cloud provider (UDP 67). These addresses are infrastructure, not hosts.

## Hosts

| Host | Address | OS | Role | Services (TCP unless stated) |
| --- | --- | --- | --- | --- |
| start | 10.35.{X}.10 | Debian 12 | Entry server, reachable from the internet (public address) | SSH 22, HTTP 80 |
| meetingcam | 10.35.{X}.11 | Debian 12 | Meeting-room camera server | SSH 22, HTTP 5000 |
| bastion | 10.35.{X}.20 and 10.135.{X}.20 | Ubuntu 22.04 | Bastion between the two networks; mail and DNS server | SSH 22, SMTP 25, DNS 53 (UDP and TCP) |
| intranet | 10.135.{X}.10 | Ubuntu 22.04 | Intranet web server, reachable from the internet (public address) | SSH 22, HTTP 80 |

The website on `intranet` runs in containers on the internal container
network 172.18.0.0/16, so `intranet` also talks to addresses such as
172.18.0.2 and 172.18.0.3 (HTTP on ports 3000 and 5000).

No other hosts are known in these subnets.

## External services

- DNS resolver of the hosting provider: 213.186.33.99 (UDP 53).
- Time: public NTP servers (UDP 123).

## Background traffic

`start` and `intranet` have public addresses. Like any server on the
internet, they receive a constant stream of unsolicited connection attempts
and scans from internet hosts. Most of them are rejected or get no reply.
The hosts answer some of them with ICMP messages, for example
"destination unreachable" (ICMP type 3).

Administrative access to the hosts is over SSH.

## Monitoring

- Each of the four hosts runs a Zeek sensor. A sensor records the
  connections that the host's network interface sees, and writes them to
  that host's conn log (`sensor` column).
- A connection between two monitored hosts is seen by both sensors, so it
  appears twice, with different `uid` values and timestamps a few
  milliseconds apart. Count such copies once.
- Zeek writes a conn record when the connection ends. So at a given time,
  connections that are still open are not in the log yet.
- `ts` is the start of the connection, in seconds since the Unix epoch
  (UTC). `duration` is in seconds. `orig_bytes` and `resp_bytes` are payload
  bytes sent by the originator and by the responder. `conn_state` and
  `history` follow the Zeek conn log documentation.
- The network intrusion detection system flags some connections as alerts.
  An alert says only that the connection is suspicious. It does not say why.
