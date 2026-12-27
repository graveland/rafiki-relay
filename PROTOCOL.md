# Protocol

JSON over HTTPS. Bytes are in standard base64. An answer other than 200 is
`{"error": "<code>", "message": "<text>"}`. Unknown fields are ignored on both sides.

## Calls of a phone

Each one starts with `GET /v1/challenge`, which returns `{"challenge": "…", "expires_in": 300}`. A
challenge works once. The request is

```json
{"key_id": "<bytes>", "data": "<bytes of a JSON object>", "proof": "<bytes>"}
```

`key_id` is the identifier of an App Attest key, decoded. `data` has the name of the call in `call`, the
`challenge`, and the fields below. `proof` is made over the SHA-256 of the bytes of `data`: with
`attestKey` for `register`, with `generateAssertion` for all others. A phone sends one call at a time,
because the counter of its signatures has to rise.

| `POST` | `call` | Fields | Returns |
|---|---|---|---|
| `/v1/devices/register` | `register` | `token`: push token in hex | `expires_in`. A code arrives at the token as a push, in the field `code` next to `aps` |
| `/v1/devices/confirm` | `confirm` | `code` | nothing. The phone now exists |
| `/v1/devices/token` | `token` | `token`: a new push token | as `register`. The old one stays in use until `confirm` |
| `/v1/devices/status` | `status` | `token` | `token_current`, and `permits`: `[{permit, server_key}]` |
| `/v1/permits/create` | `permit` | `server_key`: Ed25519, 32 bytes | `permit`. Asking again returns the same |
| `/v1/permits/revoke` | `revoke` | `permit` | nothing |

`404 device_unknown` means: make a new App Attest key and register. That happens after Apple reported the
token as gone, or when the relay lost its database.

The code push arrives while the app is open, so the app takes the code and shows nothing.

## Pushes

`POST /v1/push` with the header `Rafiki-Relay-Signature`: the Ed25519 signature, in base64, over the text
`rafiki-relay push v1` with a line feed, followed by the exact bytes of the body.

| Field | |
|---|---|
| `permit` | |
| `time` | seconds since 1970, at most 5 minutes off |
| `nonce` | 16 to 64 characters that this server never sends again |
| `kind` | `alert` shows a notification, `count` only changes the number on the icon, `background` wakes the app if iOS allows it |
| `sealed` | bytes that only the phone can open; for `alert` and `background`. About 2900 bytes fit |
| `count` | optional; how many things wait on this server. The icon shows the sum over the servers of the phone. Leave it out to have no say in the number |
| `collapse` | optional; a push replaces an earlier one with the same value, at most 64 characters. Apple and the relay see it, so it should say nothing |
| `expires_in` | seconds for which Apple keeps trying, at most a week. 0: once |

`200` means that Apple took it. The app receives `permit` and `sealed` next to `aps`.

| Answer | What the server does |
|---|---|
| `410 permit_gone`, `410 phone_gone` | forget the permit. The phone brings a new one when its app is opened |
| `429 too_many`, `503 apple` | try again after `Retry-After` seconds, with a new `time` and `nonce` and the count of then |
| `403 signature`, `403 blocked`, `400`, `409`, `413` | do not repeat |

Limits: for each permit 20 alerts at once and then one a minute, 30 counts and then one in 20 seconds, 3
background pushes and then one in 20 minutes; for each server key 300 pushes and then one a second.

The `User-Agent` of a server is `rafikid/<version>`.
