# Freed memory holds no secret

## The fact

A block of heap memory justrdp frees holds none of these secrets (#658, and #616 for the first):

- the host's password (`Credentials::password`, `ClientInfo::password`);
- the password a server sends with a redirection (`RedirectionPassword`, #820);
- the RD Gateway's cookies (`PaaCookie`, `ChannelResponse::authn_cookie`);
- the auto-reconnect random and the verifier derived from it
  (`ServerAutoReconnect::random_bits`, `ClientAutoReconnect::security_verifier`);
- the plaintext in the bulk decompressors' histories (`Mppc`, `Ncrush`, and both levels of `Xcrush`),
  where a compressed Save Session Info leaves the auto-reconnect random (#791). While the session runs
  the history keeps it, until later data overwrites it: later packets refer back to those bytes;
- Standard RDP Security's client random, pre-master and master secrets, session keys, MAC key and RC4
  state;
- licensing's premaster secret, master secret and `LicenseKeys`;
- the salts a WebAuthn request gives a PRF (hmac-secret) and the PRF's output, in the codec and the
  helper of that channel (#746);
- the message of a host dynamic channel, whatever it holds, in every buffer between the socket and the
  host, both ways (#795): the core does not know what such a message carries, so it takes each one for
  a secret.

Two rules carry it. **A copy that need not be made is not made**: the hashes take their input in parts
(`md5_of`), and an outbound frame is built in one buffer (`encode_send_data_request_frame`). **A copy
that is made is zeroed before its memory is freed**, the block a growing buffer moves out of included.

An array moves by copying its bytes, and the place it left keeps them. So a type that holds a secret
array keeps it in a `Box`, and moving the type moves a pointer.

**What is not covered:**

- the stack and registers: a hash's working state, an array on its way into its `Box`;
- what `rustls`, `sspi` and the operating system copy inside themselves, Schannel and the
  `CREDSSP` package included;
- a copy the host holds: the `&str` it gives `PaaCookie::from_token`, the array it gives
  `ClientRandom::new`, the bytes `Packet::encode` and `ClientInfo::encode_body_into` hand it, a
  dynamic channel's message once it is delivered, a `SessionCommand` still in the host's queue, and
  the frames `send_dynamic_channel` returns to a host with an adapter of its own;
- ZGFX's history (`justrdp-codecs`), which holds what the EGFX channel carries: graphics;
- what a user types: input events and the PDUs made from them;
- a static channel's messages (clipboard, drives);
- the HTTP cookies an RD Gateway, or a proxy in front of it, sets on its first connection
  (`HttpCookies`, #825);
- the RD Gateway stream's buffers once the tunnel is open. They hold the target's TLS records, but on
  a target reached with Standard RDP Security at the low level, whose server does not encrypt, they
  hold a host channel's message in clear (read in the code, not run);
- the capture files the `JUSTRDP_*_CAPTURE_FILE` variables ask for.

## Why it is cross-cutting

The secrets share no code path. The cookie goes out through the gateway, the client random into the
key derivation, and the reconnect random comes in with the session's graphics. Each crosses several
crates, and any one of them can leave a copy by letting a `Vec` grow, joining two slices, or
collecting an iterator, none of which a type at the other end can see.

## Territories it holds in

- [NLA / CredSSP authentication](../territory/nla-credssp.md): `Credentials::password` (#616), and the
  buffers the OS CredSSP stream decrypts the session in, which a Save Session Info's random passes
  through, and the one it seals a write in, where the seal fails (#792).
- [RD Gateway](../territory/rd-gateway.md): the cookie, from `PaaCookie::from_token` to the masked
  WebSocket frame or the HTTP chunk, the password kept until the second connection has signed in
  (#825), and the `authnCookie`, from the read buffer to the decoded field.
- [Logon & Save Session Info](../territory/logon-session-info.md): the reconnect random in, the
  verifier out.
- [Server redirection](../territory/server-redirection.md): the packet's password, from the read buffer to
  the event or the failure that hands it to the host, and from there to the RDSTLS request (#821).
- [Licensing](../territory/licensing.md): the licensing secrets, and `justrdp-security`'s keys.
- [Session loop & PDU dispatch](../territory/session-loop-dispatch.md): the receive buffer, the
  decrypted payload and the decompressed one a Save Session Info passes through, and the bulk
  decompressor's history.
- [Virtual channels](../territory/virtual-channels.md): the two reassemblies a host dynamic channel's
  message passes through, and the PDUs, chunks and frames made from the one the host sends.
- [WebAuthn redirection](../territory/webauthn-redirection.md): the salts in a request, the PRF's
  output in an answer.
- [Adapter drive loop](../territory/adapter-drive-loop.md): the read buffers, the randoms the
  adapter draws, and a host dynamic channel's message in a command, a frame or an undelivered output.

## What a violation looks like

Nothing fails. The bytes on the wire are the same and the value is still correct; the secret is in a
freed block. It shows in `freed_holding` (`crates/justrdp-pdu/src/freed_blocks.rs`), the test
allocator of the four crates' unit tests: it looks for a secret in every block a thread frees, also
XORed with a repeating pattern of up to four bytes, which is a WebSocket mask or an HMAC pad. It counts
only what the thread that calls it frees: a block freed on another one, tokio's blocking pool among
them, is not seen.

Shapes that broke it before #658: `Vec::new()` and then `push`; `[a, b].concat()` as a hash's input;
`collect()` into a `Vec` whose length the iterator does not give; `truncate` on an error path, which
leaves the bytes in the spare capacity; `#[derive(Debug)]` on a type that holds a `Zeroizing`, whose
own `Debug` prints the value up to `zeroize` 1.9.0. From 1.9.1 it does not, but the manifest still allows
1.8.2.

## Discovery history

- **#616** (2026-11-20): `Credentials::password`, the one copy the adapter left under NLA. It named
  the secrets below the adapter and left them to #658.
- **#658** (2026-12-23): the rest. Two are easy to miss: the UTF-16 units a decoded password passes
  through (`cursor::utf16_secret` decodes into one buffer that never grows), and the gateway's write
  buffer, where the frames after the cookie's are shorter and leave its end in the spare capacity. Its review found three more, all on the receiving side: the payload
  decrypted while connecting, the one refused for its signature, and the buffers a channel response's
  `authnCookie` came through. A type on the decoded field says nothing about the buffers before it.

- **#792** (2026-12-23): the OS CredSSP stream's receive buffers, which #733's review found. They are zeroed
  where a block is freed and not on each read. The first tests sent enough data behind the secret to
  overwrite it in the buffer, so they passed with the zeroing at the drop removed, and later with the one
  where `Channel::received` grows removed. A test of this rule needs the secret still in the block when
  the block is freed. Its review then found the send side (2026-12-24): `Channel::seal` freed the plaintext
  of a write `EncryptMessage` refused. A buffer encrypted in place holds plaintext until the call succeeds.

- **#795** (2026-12-24): the message of every host dynamic channel, which #746 had left. The issue named
  the buffers. Following a message that is *not* delivered found two more places: `process_bytes` drops
  its outputs when a later PDU of the same call fails, and a session runner drops the outputs behind a
  write that failed. Either could free a whole message. The first version zeroed through `Vec` and array
  calls and made a small message to the host about five times as slow; `SecretBytes` replaced them the
  same day.

- **#791** (2026-12-24): the bulk decompressors' histories, which #658 had left because
  `justrdp-codecs` had no `zeroize`. XCRUSH keeps the plaintext twice, once per level, when a packet has
  inner compression: before the change its dropped session freed two blocks with the random in them.

- **#820** (2026-12-28): the password in a Server Redirection, on the way #658 had closed for the reconnect
  cookie: the session zeroes its receive buffer and the decrypted payload in the call that brought the
  packet, the connect machine when it frees them, and a session runner its read buffer when it returns. The
  capture files hold it in clear, as they hold every byte the server sent.

## Where it will recur

- A new PDU, or a new field, that carries a key, a cookie or a password.
- A buffer on the path of one of these secrets that starts to grow, or a layer that copies the payload
  it wraps.
- A `Zeroizing` field in a type that derives `Debug`.
- An early return that drops what was already decoded or not yet written.
- A zeroing put on a path every PDU takes. It cannot be optimised out, so the session zeroes its
  receive buffers only in a call that brought a Save Session Info or a redirection, or delivered a host dynamic
  channel's message, and the gateway stream its read and write buffers only while the tunnel opens. A helper that
  returns a `Zeroizing` puts that cost on every caller.
- A `Zeroizing<Vec<u8>>` or a `Zeroizing` array for a large or a busy buffer. `zeroize` clears a `Vec`, an
  array or a boxed slice an element at a time, on drop too, and only a plain slice in bulk (from 1.9.2).
  The crates' `SecretBytes` zeroes the same bytes in bulk; what it saves is in
  [Virtual channels](../territory/virtual-channels.md).
