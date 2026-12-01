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
  the recipient with the passkey. Expiry protects against a passkey or
  device compromised later; anyone who fetched the day key while it
  existed could have kept it.
- **Directory.** Public keys are registered under the login that the
  proxy in front of the server asserts (`Tailscale-User-Login`), so a
  sender's name is verified, not typed.

The server never sees a secret, a private key or an envelope.

## Link format (v1)

Base64url after `#`:

    version(1) day(2) sender(32) n(1) n×[enc(32) sealedKey(32)] body

The body is AES-128-GCM under a fresh 16-byte content key, with the
header as additional data. Each slot seals that key to one recipient key
(a person can have several passkeys), with the header and SHA-256 of the
body as additional data, so no recipient can swap the body for another.
Secrets are limited to 2500 bytes so the link fits in one chat message.

## Without a server

<https://crgimenes.github.io/envelope/> is Envelope with no server at
all, ready to use: `docs/index.html`, published with GitHub Pages. The
cryptography is the same as the server version (a test keeps the two in
step); what lives in the browser instead:

- your name, your public key and your contacts stay in this browser; a
  contact is whoever's link you opened, shown with a short code to
  compare with them by another channel;
- expiry is the page refusing envelopes older than three days, since
  there is no server to forget a day key;
- the CSP is a meta tag (Pages sends no headers), kept in step with the
  page by a test.

The page shares its origin with the other project pages under
crgimenes.github.io.

The server version is an extra for teams: names checked against the
company login instead of codes compared by hand, expiry that holds even
against someone who keeps a link and later gets the passkey, and access
only from inside the VPN.

## Running

    go build && ./envelope -rpid example.ts.net
    tailscale serve --bg --https=8443 http://127.0.0.1:8378

The server trusts the identity header, so it must listen on loopback or
a Unix socket behind the proxy. Its data goes to `data/` beside the
executable. The RP ID binds every passkey: changing the host name
or `-rpid` later loses every key.

### On a shared Linux server

    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build

An installation is one directory, anywhere: the executable, its `data`
directory and its socket sit side by side. Relative `-data` and `unix:`
paths are taken next to the executable, not the working directory.

Prefer a Unix socket to a loopback port: any local process can reach
127.0.0.1 and send its own identity header. Keep the directory for root
only (where `tailscaled` runs) and the server in a tmux session:

    mkdir -m 700 /opt/envelope && cp envelope /opt/envelope/
    tmux new -d -s envelope '/opt/envelope/envelope -addr unix:envelope.sock -rpid example.ts.net'
    tailscale serve --bg unix:/opt/envelope/envelope.sock

Open `/#check` on each device to see whether its browser and passkey
provider support PRF. Without PRF the browser is not supported.

## Using it

- **Ask** (the first screen): describe what you need and send the link
  you get. The answer comes back sealed to you.
- **Answer or send**: the request link opens the send form already
  addressed. Paste the secret, touch the passkey; the link is already
  in the clipboard.
- **Open**: click the link, touch the passkey, copy the secret.
- **Contact**: the Ask screen also holds a ready link with your public
  key, for people who want to send you envelopes without being asked.
- **Your keys**: one entry per passkey you have used, with device and
  date. Removing old ones keeps the directory small; a key still in use
  comes back the next time its passkey is used.

Request and contact links are base64url with a timestamp and a CRC32.
That keeps names and notes out of plain-text search; it is not
encryption, and a request carries nothing secret.

The first action creates the passkey; there is no sign-up. Language and
theme follow the system and can be switched from the header.

## License

MIT. Icons from [Bootstrap Icons](https://icons.getbootstrap.com), MIT,
© The Bootstrap Authors.
