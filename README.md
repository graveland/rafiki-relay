# rafiki-relay

Passes push notifications from [rafiki](https://github.com/graveland/rafiki) servers to iPhones and
iPads.

Apple accepts a push for an app only from the holder of a key of the team that built it. This service
holds that key for one build of the [Rafiki app](https://github.com/graveland/rafiki-client), so that
anyone's `rafikid` can notify its own users without having the key.

**Status:** in use by the Rafiki app and `rafikid` from version 0.9.23 on.

## Who can push to whom

A server can push only to phones that accepted it:

1. The app proves with Apple's [App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)
   that it is the real app, and that it holds its push token.
2. It asks for a *permit* for the public key of one server, and gives the permit to that server.
3. The server names the permit in each push and signs the push with its key.

A permit works for one phone and one server key, so a stolen one is useless, and a modified server
reaches nobody but its own users. They can revoke its permit in the app at any time. There are no accounts.

## What the relay sees

| It sees | It does not see |
|---|---|
| the public key of the server and which phones it pushes to | texts, titles, names: they are sealed for the phone |
| when, how often, and the size of the sealed text | the login of the app, or anything else on the server |
| one number for the app icon, if the server sends it | what the number counts |
| the IP addresses of servers and phones | |

It stores phones (public key, push token), permits (server key, last number, day of the last push, rafiki
version) and blocked servers. It keeps no record of pushes. IP addresses are used for limits, in memory.
Its metrics are totals and are not public.

Apple sees the phone, the time, the number and the sealed text.

## Running your own

You need this only for your own build of the app: pushes for another team's build are refused by Apple.

1. In the Apple developer account, make a key for the Apple Push Notifications service and download the
   `.p8` file.
2. Start the container behind a proxy that does TLS:

   ```
   docker run -p 8080:8080 -v relay:/data -v ./AuthKey.p8:/key.p8:ro \
     -e APNS_KEY_FILE=/key.p8 -e APNS_KEY_ID=ABC123DEFG \
     -e APPLE_TEAM_ID=TEAM123456 -e APP_BUNDLE_ID=com.example.rafiki \
     ghcr.io/graveland/rafiki-relay:main
   ```

| Variable | |
|---|---|
| `APNS_KEY_FILE`, `APNS_KEY_ID` | the push key and its ID |
| `APPLE_TEAM_ID`, `APP_BUNDLE_ID` | the app |
| `RELAY_LISTEN` | the public service, `:8080` |
| `RELAY_METRICS_LISTEN` | Prometheus metrics at `/metrics`, `:9090`. Do not publish this port |
| `RELAY_DATABASE` | the SQLite file, `/data/relay.db` in the container |
| `RELAY_CLIENT_IP_HEADER` | the header in which your proxy puts the caller's address, such as `X-Forwarded-For`. Its last value counts. Without it, all callers behind a proxy share one limit |

Run one instance: limits and one-time values are in its memory. Losing the database is harmless,
because the apps ask for new permits by themselves.

`rafiki-relay block <server key>` refuses all pushes of a server, `unblock` allows them again.

## Development

`make check` runs the linter and the tests. The requests are described in [PROTOCOL.md](PROTOCOL.md).
`cmd/simrelay` is a relay for tests with the iOS simulator, which cannot prove that the app is real. It is
a program of its own, not part of the container.

A `v*` tag makes a release: binaries for Linux, and `release.txt` with their checksums, signed with an
SSH key (`release.txt.sig`, namespace `rafiki-relay-release`). The machine of rafiki-relay.graveland.dev
checks the signature, installs the release by itself and goes back to the old one if the new one does not
answer. `/healthz` says which release is running, and the workflow fails if that is not the new one.

Licensed under Apache 2.0.
