# Web pages and logging in through the browser

The server can serve a few web pages, for signing up, logging in,
managing an account and running the server, and OAuth 2 endpoints, so
other apps can log people in without seeing their password. The Heimdall
apps do everything over their own connection, so a server can run with
the pages off.

Every page shows a note under its header: "Experimental. Heimdall is new
and very experimental. Expect bugs and breaking changes, and do not rely
on it for anything that matters yet." It stays while Heimdall is
experimental; no setting hides it.

## Turning them on or off

They are on to start with. The `[web]` section of the config changes that
(see [`[web]`](configuration.md#web)):

```toml
[web]
enabled = true
# bind = "127.0.0.1:7374"
```

- `enabled = false` turns them off, OAuth included, and their addresses
  are not found. Accounts are then made in the apps or with
  `heimdall-server user add`, and apps cannot log in through the browser.
- `bind` serves the pages and the OAuth endpoints on an address of their
  own instead of beside the WebSocket. `/ws` and `/.well-known/heimdall`
  stay on `[server] bind`, which then answers "not found" for the pages.
  Point nginx's page locations at the new address.

The discovery document says which: `web_login` is `true` when the pages
are served, and `false` when they are not, with `web` and `oauth` null,
so the apps leave out logging in through the browser. With the pages on
their own address, `web` still names the WebSocket's host over HTTPS,
since nginx serves both there.

A server built with `--no-default-features` has no web code at all and
ignores `[web]`.

## The pages

Each page's title is in bold. The pages are plain HTML forms. Every page
has links to **Home**, and either **Your account** (and **Admin**, for
admins and owners) or **Log in** and **Sign up**.

- `/`, **Heimdall for** and the domain: says which server this is, and
  links to log in and, as the sign-up mode allows, to **Sign up** or **Ask
  for an account**. With sign-ups closed it says "Sign-ups are closed. Ask
  an admin of this server for an account or an invite."
- `/signup`, **Sign up**, or **Ask for an account** when sign-ups need
  approval: **Username**, **Password** and **Confirm password**, and with
  approval, **Note to the admins (optional)**. Runs a script.
- `/login`, **Log in**: **Address** and **Password**, then two-step
  verification if it is on; or **Log in with a passkey**, which needs
  nothing else. Runs a script.
- `/login/app`, **Log in with the app**: for a browser without
  JavaScript, or without the password at hand. **Get a code** shows a code,
  and an app already logged in as you approves it, in its login security
  settings or with `account approve` and the code in the terminal apps.
  The code lasts 15 minutes.
- `/account`, **Your account**, in sections:
  - **Log in to the app**: **Get a login link**, a one-time link and QR
    code that logs the app in.
  - **Apps and devices**: the devices, browsers and allowed apps logged in
    to the account, each with **Log out** and its name.
  - **Login security**: **Authenticator app** (**Set up an authenticator
    app**, with its setup key as text and as a QR code, or **Turn off the
    authenticator app**), **Passkeys** (each with **Remove passkey** and its name), and
    **Backup codes** (**Create new backup codes**).
  - **Password**: a link to the password page.
  - **Log out**: **Log out of this browser**.
- `/account/password`, **Password and passkeys**: **Change password**,
  which logs out every other browser and device, and **Add a passkey**.
  Runs a script.
- `/device`, **Allow an app**: allowing an app that shows a code; see
  [the device grant](#the-device-grant).
- `/admin`, **Server admin**, for the server's admins and owners only;
  moderators use the apps. Its sections:
  - **Sign-ups**: the mode, and for owners, **Who can sign up**: **Admins
    only (invites still work)**, **Anyone, with admin approval** or
    **Anyone**, then **Save**.
  - **Announcement**: **Send to everyone**.
  - **Message of the day**: **Save**; leave it empty for none.
  - **Waiting for approval**: each request, with its note, and **Approve**
    and **Reject**, each followed by the name.
  - **Bot requests**: each request, with what the bot does and who runs
    it, and **Approve NAME as a bot** and **Reject NAME as a bot**.
  - **Accounts**: each account with its role, **Disable** or **Enable**
    followed by the name (not for your own account), and **Remove bot
    label from NAME** for bots.

A login link from the account page works once, within ten minutes, and
logs the app in as a password would; the apps ask before using one.

Passkeys are tied to the host name of the web pages' address, so they
need a name, not an IP address.

A web login lasts 12 hours, or until the person logs out of that browser.

## Scripts and security headers

Only the three pages that take a password (**Log in**, **Sign up** and
**Password and passkeys**) run a script: the site's own OPAQUE code,
compiled from the protocol's Rust to WebAssembly, so the password is
checked in the browser and never sent. Without JavaScript, those pages
say so and offer the app instead: logging in with it, or on the sign-up
page, signing up in it.

Every page is sent with:

- A Content-Security-Policy that allows no scripts at all, no framing, no
  base URL, and forms only to this site:
  `default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
- On the three password pages only, the same with `script-src 'self'
  'wasm-unsafe-eval'` and `connect-src 'self'` added, and the scripts
  checked by Subresource Integrity.
- `Referrer-Policy: no-referrer`, since login links carry a token.
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`
  and `Strict-Transport-Security`.

Web logins are random 256-bit tokens, kept only as hashes, in a
`__Host-` cookie that is `Secure`, `HttpOnly` and `SameSite=Strict`. Every
form a logged-in person sends carries a CSRF token, and every POST must
come from this site. Log-in and sign-up attempts are limited per address
(see [limits](operating.md#limits)), and the sample nginx site adds its
own limits in front.

Because the cookie is `Secure` and `__Host-`, the pages work only over
HTTPS, through nginx.

## OAuth for other apps

Other apps log people in with OAuth 2, so they never see a password.
`/.well-known/oauth-authorization-server` lists the endpoints, and the
discovery document points to it.

1. The app registers: `POST /api/v1/apps` with `client_name` (1 to 100
   characters), `redirect_uris` (up to 5) and `scopes`, as JSON or a form.
   It gets a `client_id` and a `client_secret`. With
   `"token_endpoint_auth_method": "none"` it is a public app with no
   secret. Without `scopes`, it gets `read`.
2. It sends the person to `/oauth/authorize`, the authorization code
   grant, with PKCE (S256) required. They log in if needed, see what the
   app asks for under **Permissions**, and choose **Allow** and the app's
   name, or **Deny**.
3. It trades the code at `/oauth/token` for a token, and can give the
   token back at `/oauth/revoke`.

A redirect URI may be HTTPS; plain HTTP to `127.0.0.1`, `[::1]` or
`localhost`, which the app may come back to on any port, as RFC 8252
describes; or an app's own scheme with a dot in it, such as
`org.example.app:/callback`. The out-of-band
`urn:ietf:wg:oauth:2.0:oob` is not supported.

### The device grant

Apps with no browser at hand, such as the terminal apps, use the device
authorization grant (RFC 8628):

1. The app asks `/oauth/device` for a code.
2. It shows the code and the address `/device`. The person opens that on
   any device, logs in, types the code, and allows or denies the app.
   Codes are eight letters, such as `BCDF-GHJK`, and last 15 minutes.
3. Meanwhile the app asks `/oauth/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code` every 5
   seconds until it is answered.

An app that only does this registers with no redirect URIs.

### Scopes

- `read`: `GET /api/v1/accounts/verify_credentials`, the account's name,
  address, and whether it is an admin.
- `talk`: logging in to the WebSocket with the token and using
  conversations, Echo and push. Unlike the Heimdall apps' own logins, such
  an app cannot change the account: its keys, devices, saved data, key
  backup and inbox, and linking devices, stay with apps the person logged
  in to themselves.
- `admin`: server administration over the WebSocket, for the server's
  staff, each as their role allows. Without it, a staff member's app sees
  a plain account.
- `account`: for the person's own Heimdall apps logging in through the
  browser. The approval page says plainly that it gives the app everything
  the password does. The first WebSocket login with the token uses it up,
  as a one-time login link is used up, and gets a device token instead:
  the app becomes one of the account's devices, with its keys, as if it
  had logged in with the password. It is a staff device only if `admin`
  was approved with it. Only an app with no secret whose redirect URIs are
  all plain HTTP to this computer, or that has none and logs in with a
  code, may register for it. The **Allow an app** page at `/device` gives
  the same warning.

App tokens last a year from their last use, as device tokens do, and show
on the account page under the app's name, where they can be logged out.
None of `read`, `talk` or `admin` reaches what is said: an app with such a
token is not one of the person's devices, cannot be linked as one, and so
cannot decrypt anything. Only `account` makes an app a device, and the
approval page says so.
