# Freed memory holds no secret

## The fact

A block of heap memory justrdp frees holds none of these secrets (#658, and #616 for the first):

- the host's password (`Credentials::password`, `ClientInfo::password`);
- the RD Gateway's cookies (`PaaCookie`, `ChannelResponse::authn_cookie`);
- the auto-reconnect random and the verifier derived from it
  (`ServerAutoReconnect::random_bits`, `ClientAutoReconnect::security_verifier`);
- Standard RDP Security's client random, pre-master and master secrets, session keys, MAC key and RC4
  state;
- licensing's premaster secret, master secret and `LicenseKeys`;
- the salts a WebAuthn request gives a PRF (hmac-secret) and the PRF's output, in the codec and the
  helper of that channel (#746).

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
  `ClientRandom::new`, the bytes `Packet::encode` and `ClientInfo::encode_body_into` hand it;
- the bulk decompressor's history (`justrdp-codecs`), which keeps the plaintext of a compressed Save
  Session Info until later data overwrites it or the session ends, and is freed as it is;
- what a user types: input events and the PDUs made from them;
- the buffers a host dynamic channel's message passes through between the socket and the host, and
  back: the core does not know what such a message holds, so a WebAuthn salt or a PRF's output stays
  in the freed receive, reassembly and send buffers (#746);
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
  WebSocket frame, and the `authnCookie`, from the read buffer to the decoded field.
- [Logon & Save Session Info](../territory/logon-session-info.md): the reconnect random in, the
  verifier out.
- [Licensing](../territory/licensing.md): the licensing secrets, and `justrdp-security`'s keys.
- [Session loop & PDU dispatch](../territory/session-loop-dispatch.md): the receive buffer, the
  decrypted payload and the decompressed one a Save Session Info passes through.
- [WebAuthn redirection](../territory/webauthn-redirection.md): the salts in a request, the PRF's
  output in an answer.
- [Adapter drive loop](../territory/adapter-drive-loop.md): the read buffers, and the randoms the
  adapter draws.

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
own `Debug` prints the value.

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

## Where it will recur

- A new PDU, or a new field, that carries a key, a cookie or a password.
- A buffer on the path of one of these secrets that starts to grow, or a layer that copies the payload
  it wraps.
- A `Zeroizing` field in a type that derives `Debug`.
- A zeroing put on a path every PDU takes. `zeroize` writes a byte at a time and cannot be optimised
  out, so the session zeroes its receive buffers only in the call a Save Session Info arrived in, and
  the gateway stream its read and write buffers only while the tunnel opens. A helper that returns a
  `Zeroizing` puts that cost on every caller.
