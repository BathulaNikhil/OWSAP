# Proxy and local CA

`owsap-proxy` captures HTTP flows for replay with `owsap scan flow`. For HTTPS
it can terminate TLS using a **local certificate authority** that only you hold.

## Plain HTTP (no CA needed)

```bash
owsap proxy serve --port 8088
# point your client at http://127.0.0.1:8088, then:
owsap proxy flows
owsap scan flow <flow-id> --allow-private
```

## HTTPS interception

```bash
owsap-proxy ca init            # creates .owsap/ca/ca.pem and ca-key.pem
owsap-proxy ca show            # prints the CA fingerprint
owsap-proxy serve --mitm --port 8088
```

Captured HTTPS flows retain their `https` scheme, so
`owsap scan flow <flow-id>` replays them as HTTPS targets rather than
downgrading them to HTTP.

- The CA private key (`ca-key.pem`) stays in `.owsap/ca/`, which is gitignored.
  Never share or commit it: anyone holding it can impersonate sites to any
  client that trusts the CA.
- The proxy verifies **upstream** origins against the standard web roots.
  Add private roots with `--upstream-ca <file>` or `$OWSAP_UPSTREAM_CA`.
- Compare the fingerprint from `ca show` with what your client reports before
  trusting the CA.

## Making a client trust the CA

For OWSAP's own scanner you do not need to change the OS trust store:

```bash
export OWSAP_CA=.owsap/ca/ca.pem
owsap scan flow <flow-id> --allow-private
```

For a browser or another tool, import `.owsap/ca/ca.pem` using your OS's
standard mechanism. Typical commands (review before running; they change
system trust):

| OS | Install | Remove |
|---|---|---|
| Windows (current user) | `certutil -addstore -user Root .owsap\ca\ca.pem` | `certutil -delstore -user Root "<CA subject>"` |
| macOS | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db .owsap/ca/ca.pem` | `security delete-certificate -c "<CA subject>"` |
| Debian/Ubuntu | `sudo cp .owsap/ca/ca.pem /usr/local/share/ca-certificates/owsap-ca.crt && sudo update-ca-certificates` | delete the file, then `sudo update-ca-certificates --fresh` |

OWSAP does not modify your OS trust store for you. Remove the CA from the trust
store when you are done testing, and run `ca init` again to rotate it.

## Safety notes

- The proxy binds to loopback only.
- Captured flows can contain credentials and session tokens; treat
  `.owsap/flows/` as sensitive.
- Replay obeys the same SSRF rules as every other scan.
