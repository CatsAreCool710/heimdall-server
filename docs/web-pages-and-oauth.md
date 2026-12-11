# Web pages and OAuth

The server can serve a few web pages, for signing up, logging in, managing
an account and administering the server, and OAuth 2 endpoints, so other
apps can log people in without seeing their password. Both are optional:
the Heimdall apps do everything over their own connection, and a server
runs fine with the pages off.

Every page shows a notice under its header that Heimdall is very
experimental and not to be relied on yet. It stays while Heimdall is
experimental; there is no setting to hide it.

## Turning them on or off

They are on by default. The `[web]` section of the config changes that
(see [configuration](configuration.md#web)):

```toml
[web]
enabled = true
# bind = "127.0.0.1:7374"
```

- `enabled = false` turns them off, OAuth included: their addresses are
  not found. Accounts are then made from the apps or with
  `heimdall-server user add`, and apps cannot log in through the browser.
- `bind` serves the pages and the OAuth endpoints on an address of their
  own instead of beside the WebSocket. `/ws` and `/.well-known/heimdall`
  stay on `server.bind`, which then answers "not found" for the pages;
  point nginx's page locations at the new address.

The discovery document says which: `web_login` is `true` when the pages
are served, and `false` when they are not, with `web` and `oauth` null, so
the apps leave out logging in through the browser. With the pages on their
own address, `web` still names the WebSocket's host over HTTPS, as nginx
serves both there.

A server built with `--no-default-features` has no web code at all and
ignores `[web]`, saying so in its log if the config turns the pages on.

## The pages

They are plain HTML forms, so they work with any browser and screen
reader.

| Address | What it is for | Runs a script |
|---------|----------------|---------------|
| `/` | Says which server this is, and links to log in and, when sign-ups allow, to sign up. | No |
| `/signup` | Making an account, or asking for one when sign-ups need approval. | Yes |
| `/login` | Logging in with a password, and two-step verification if it is on; or with a passkey alone. | Yes |
| `/login/app` | Logging in without JavaScript or without the password at hand: the page shows a code, and an app already logged in as you approves it. | No |
| `/account` | Getting a one-time login link for the app (also as a QR code), the logged-in devices and browsers, turning an authenticator app on or off (its setup key as text and a QR code), new backup codes, removing passkeys, the apps you allowed, and logging out. | No |
| `/account/password` | Changing your password, which logs out everything else, and adding a passkey. | Yes |
| `/device` | Allowing an app that shows a code (the device grant, below). | No |
| `/admin` | For the server's admins and owners (moderators use the apps): the sign-up mode, sign-up requests, bot requests and bot labels, accounts (disable and enable), announcements and the message of the day. | No |

A login link from the account page works once, within ten minutes, and
logs the app in like a password would; the apps ask before using one.

Passkeys are tied to the host name of the web pages' address, so they
need a name, not an IP address.

## Scripts and security headers

Only the three pages that take a password (log in, sign up, the password
page) run a script: the site's own OPAQUE code, compiled from the
protocol's Rust to WebAssembly, so the password is checked in the browser
and never sent. Without JavaScript those pages say so and offer the app
instead: logging in with it, or on the sign-up page, signing up in it.

Every page is sent with:

- a Content-Security-Policy that allows no scripts at all, no framing, no
  base URL and forms only to this site:
  `default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`;
- on the three password pages only, the same plus `script-src 'self'
  'wasm-unsafe-eval'` and `connect-src 'self'`, with the scripts checked
  by Subresource Integrity;
- `Referrer-Policy: no-referrer`, as login links carry a token;
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Cache-Control: no-store` and `Strict-Transport-Security`.

Sessions are random 256-bit tokens, stored only as hashes, in a `__Host-`
cookie that is `Secure`, `HttpOnly` and `SameSite=Strict`. Every form a
logged-in person sends carries a CSRF token, and every POST must come from
this site. Log-in and sign-up attempts are rate limited per address (see
[limits](operating.md#limits)); nginx's sample site adds its own limits in
front.

Because the cookie is `Secure` and `__Host-`, the pages work only over
HTTPS, through nginx.

## OAuth for other apps

Other apps log people in with OAuth 2, so they
never see a password. `/.well-known/oauth-authorization-server` lists the
endpoints, and the discovery document points to it.

1. The app registers: `POST /api/v1/apps` with `client_name`,
   `redirect_uris` and `scopes`, as JSON or a form (the field names
   many social servers' app APIs use). It gets a `client_id` and `client_secret`. With
   `"token_endpoint_auth_method": "none"` it is a public app with no
   secret.
2. It sends the person to `/oauth/authorize`: the authorization code
   grant, with PKCE (S256) required. They log in if needed, see what the
   app asks for, and choose Allow or Deny.
3. It trades the code at `/oauth/token` for a token, and can give the
   token back at `/oauth/revoke`.

Redirect URIs may be HTTPS, loopback (`http://127.0.0.1`, which the app
may come back to on any port, as RFC 8252 describes) or an app's own
scheme, such as `org.example.app:/callback`. The out-of-band
`urn:ietf:wg:oauth:2.0:oob` is not supported.

### The device grant

Apps with no browser at hand, such as the terminal clients, use the
device authorization grant (RFC 8628):

1. The app asks `/oauth/device` for a code.
2. It shows the code and the address `/device`. The person opens that on
   any device, logs in, enters the code, and allows or denies the app.
   Codes are eight letters, such as `BCDF-GHJK`, and last 15 minutes.
3. Meanwhile the app asks `/oauth/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code` every 5
   seconds until it is answered.

An app that only does this registers with no redirect URIs.

### Scopes

| Scope | Allows |
|-------|--------|
| `read` | `GET /api/v1/accounts/verify_credentials`: the account's name, address, and whether it is an admin. |
| `talk` | Logging in to the WebSocket with the token (`token_login`) and using conversations, Echo and push. Unlike the Heimdall apps' own logins, such an app cannot change the account: its keys, devices, saved data, key backup and inbox, and linking devices, stay with apps the person logged in to themselves. |
| `admin` | Server administration over the WebSocket, for the server's staff (moderators, admins and owners), each as their role allows. Without it, a staff member's app sees a plain account. |
| `account` | For the person's own Heimdall apps logging in through the browser. The approval page says plainly that it gives the app everything the password does. The first WebSocket login with the token uses it up, as a one-time login link is, and gets a device token instead: the app becomes one of the account's devices, with its keys, as if it had logged in with the password. It is an admin's device only if `admin` was approved with it. Only an app with no secret (`token_endpoint_auth_method` `none`) whose redirect URIs are all plain `http` to this computer, or that has none and logs in with a code, may register for it; the code approval page at `/device` gives the same warning. |

Tokens last a year from their last use, like device tokens, and show on
the account page under the app's name, where they can be logged out. None
of `read`, `talk` or `admin` reaches what is said: an app with such a
token is not one of the person's devices, cannot be linked as one, and so
cannot decrypt anything. Only `account` makes an app a device, and the
approval page says so.
