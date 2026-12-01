# Envelope

Send a password, an API key or a connection URL to someone without it
ever sitting in plain text in a chat or mail history.

The secret is sealed in your browser to the recipient's public key and
travels inside the link itself, after the `#`, which browsers never send
to a server. Only the recipient can open it, the recipient sees who sent
it, and the link stops working after a few days.

There is nothing to install. The private key comes from a passkey (Face
ID, Touch ID, Windows Hello, a security key) through the WebAuthn PRF
extension: it is rebuilt in memory on every unlock and never stored.

## How it works

- **Keys.** The passkey's PRF output goes through HPKE `DeriveKeyPair`
  to an X25519 key pair. Same passkey, same key, on every synced device.
- **Sealing.** HPKE (RFC 9180) in `mode_auth_psk` with DHKEM(X25519,
  HKDF-SHA256), HKDF-SHA256 and AES-128-GCM, all WebCrypto. Auth proves
  the sender; the PSK is a key of the day.
- **Expiry.** The server creates one random key per day and deletes it
  after `-keep` days. Without it nobody can open the envelope, not even
  the recipient with the passkey.
- **Directory.** Public keys are registered under the login that the
  proxy in front of the server asserts (`Tailscale-User-Login`), so a
  sender's name is verified, not typed.

The server never sees a secret, a private key or an envelope.

## Link format (v1)

Base64url after `#`:

    version(1) day(2) sender(32) n(1) n×[enc(32) sealedKey(32)] body

Each slot seals a 16-byte content key to one recipient key (a person can
have several passkeys). The body is AES-128-GCM under that key, with
everything before it as additional data.

## Running

    go build && ./envelope -rpid example.ts.net
    tailscale serve --bg --https=8443 http://127.0.0.1:8378

The server trusts the identity header, so it must listen on loopback
behind the proxy. The RP ID binds every passkey: changing the host name
or `-rpid` later loses every key.

Open `/#check` on each device to see whether its browser and passkey
provider support PRF. Without PRF the browser is not supported.

## Using it

- **Send**: pick a person, paste the secret, touch the passkey. The link
  is already in the clipboard; paste it in the chat.
- **Ask**: describe what you need and send the link you get. The answer
  comes back sealed to you. Left blank, it is a link anyone can use to
  send you envelopes.
- **Open**: click the link, touch the passkey, copy the secret.

The first action creates the passkey; there is no sign-up. Language and
theme follow the system and can be switched from the header.

## License

MIT. Icons from [Bootstrap Icons](https://icons.getbootstrap.com), MIT,
© The Bootstrap Authors.
