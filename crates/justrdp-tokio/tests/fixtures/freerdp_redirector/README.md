# `freerdp_redirector/` — a server that sends a Server Redirection

No server in this project's lab sends a Server Redirection PDU, since that takes a farm with a connection
broker. `redirector.c` is a small server on FreeRDP's server library (`libfreerdp-server3`) that does. The
PDU is written by FreeRDP, and what the redirected client then sends is read by FreeRDP.

`run.sh PORT DIR [ADDRESS]` builds it in `DIR`, makes a throwaway certificate there and serves on
loopback until it is stopped:

| Port | What it does |
|---|---|
| `PORT` | redirects between licensing and the Demand Active PDU |
| `PORT` + 1 | redirects once the session is active |
| `PORT` + 2 | the target: appends a line with the user name, the domain, the password's length, the Client Cluster Data and the routing token to `DIR/target.log` |
| `PORT` + 3 | with `ADDRESS` only: redirects to it by address, as the PDU's one field |

The first two send a token, a session ID, a user name, a domain, a password made up for the test, an address
and a name. Each port takes TLS and Standard RDP Security, whichever the client asks for. The PDU names no
port, so the tests add it.

Three ignored tests of `justrdp-tokio` use it. They read `JUSTRDP_REDIRECTOR` (`127.0.0.1:PORT`) and, the
first two, `JUSTRDP_REDIRECTOR_LOG` (the path of `target.log`):

```sh
cargo test -p justrdp-tokio --lib freerdp_redirects -- --ignored --test-threads=1
cargo test -p justrdp-tokio --lib a_redirection_to_the_real_vm -- --ignored
```

The last one needs `ADDRESS` to be the test VM's, and `JUSTRDP_TEST_USERNAME` and `JUSTRDP_TEST_PASSWORD`.
From Windows the servers can run in WSL: its loopback ports are reachable on `127.0.0.1`, and `target.log`
under `\\wsl.localhost\`.

Ran on 2026-12-28 with FreeRDP 3.33.1 on Ubuntu 24.04. What it showed is in
[`docs/map/territory/server-redirection.md`](../../../../../docs/map/territory/server-redirection.md).

FreeRDP's API can send a token only as `Cookie: msts=…` ended by CR LF, and always the Enhanced Security
form. The Standard Security form (2.2.13.2) is covered by the specification's own dump and the core's tests.
