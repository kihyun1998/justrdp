# `freerdp_redirector/` — a server that sends a Server Redirection

No Windows server in this project's lab sends a Server Redirection PDU, since that takes a farm with a
connection broker. `redirector.c` is a small server on FreeRDP's server library (`libfreerdp-server3`) that does. The
PDU is written by FreeRDP, and what the redirected client then sends is read by FreeRDP.

`run.sh PORT DIR [ADDRESS [FQDN]]` builds it in `DIR`, makes a throwaway certificate there and serves on
loopback until it is stopped:

| Port | What it does |
|---|---|
| `PORT` | redirects between licensing and the Demand Active PDU |
| `PORT` + 1 | redirects once the session is active |
| `PORT` + 2 | the target: appends a line with the user name, the domain, the password's length, the Client Cluster Data and the routing token to `DIR/target.log` |
| `PORT` + 3 | with `ADDRESS` only: redirects to it by address, and with `FQDN` by that name too; the PDU holds nothing else |

The first two send a token, a session ID, a user name, a domain, a password made up for the test, an address
and a name. Each port takes TLS and Standard RDP Security, whichever the client asks for. The PDU names no
port, so the tests add it.

Four ignored tests of `justrdp-tokio` use it. The first three read `JUSTRDP_REDIRECTOR` (`127.0.0.1:PORT`) and, the
first two, `JUSTRDP_REDIRECTOR_LOG` (the path of `target.log`):

```sh
cargo test -p justrdp-tokio --lib freerdp_redirects -- --ignored --test-threads=1
cargo test -p justrdp-tokio --lib a_redirection_to_the_real_vm -- --ignored
cargo test -p justrdp-tokio --lib a_redirection_through_a_real_rd_gateway -- --ignored
```

The last two need `ADDRESS` to be the test VM's, and `JUSTRDP_TEST_USERNAME` and `JUSTRDP_TEST_PASSWORD`. The
third needs the servers started without `FQDN`: it checks the target's name against its address.
From Windows the servers can run in WSL: its loopback ports are reachable on `127.0.0.1`, and `target.log`
under `\\wsl.localhost\`.

The last one reads the `JUSTRDP_TEST_GATEWAY*` variables instead of `JUSTRDP_REDIRECTOR`
([`docs/map/territory/rd-gateway.md`](../../../../../docs/map/territory/rd-gateway.md)). The gateway has to reach
`PORT` + 3, which listens on loopback, so a TCP relay on an address of the gateway's network goes in front of it,
and the gateway's policy has to allow both the relay and the VM. A policy that holds one target, like the sample
plug-in's, has to be changed between the two tunnels: the relay can hold its connection until that is done.
The relay also has to pass the server's close on about a second late: this server closes right after the
redirection, and the gateway then lost it in 4 of 44 runs.

Ran on 2026-12-28 and, through the gateway, 2026-12-29 with FreeRDP 3.33.1 on Ubuntu 24.04. What it showed is in
[`docs/map/territory/server-redirection.md`](../../../../../docs/map/territory/server-redirection.md).

FreeRDP's API can send a token only as `Cookie: msts=…` ended by CR LF, and always the Enhanced Security
form. The Standard Security form (2.2.13.2) is covered by the specification's own dump and the core's tests.

## RDSTLS

Three more ports are for the sign-in with RDSTLS (`[MS-RDPBCGR]` 5.4.5.3):

| Port | What it does |
|---|---|
| `PORT` + 4 | redirects while the client connects, with a password marked as encrypted, a GUID and the certificate of the next port |
| `PORT` + 5 | the target: takes the RDSTLS sign-in with exactly that password, GUID, user name and domain, and reports to `target.log` too |
| `PORT` + 6 | redirects as `PORT` + 4 does, with another server's certificate |

One ignored test uses them, with the two variables above:

```sh
cargo test -p justrdp-tokio --lib freerdp_signs -- --ignored
```

FreeRDP's server compares the password as UTF-16 text and does not hold it to one use, so the "encrypted"
password here is text, and signing in with it again would work. Ran on 2026-12-29 with FreeRDP 3.33.1 on Ubuntu 24.04.
