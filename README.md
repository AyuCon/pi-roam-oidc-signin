# OIDC sign-in

A Pi Roam plugin that signs people in with an outside OpenID Connect provider — tested with Zitadel on Pi Roam 1.10.0. Other issuers need HTTPS discovery, signed ID tokens, and Authorization Code with S256 PKCE. It registers itself as a sign-in provider under the sign-in plugin's prefix
(`/_pi-roam/sign-in/oidc/`), runs the Authorization Code flow with PKCE through `openid-client`, and maps the
immutable issuer + subject pair of a verified ID token onto a Roam person via `SignInFlow`. Group claims map to Roam
groups and gate who may sign in. The local owner link keeps working beside it as the break-glass path.

## Why native

- The OIDC checks are done by `openid-client` (issuer, audience, signature, expiry, `state`, `nonce`), not by hand.
- Identity mapping lives in the sign-in plugin's identity table: one `(provider, issuer|subject)` row per person,
  persisted, keyed on the immutable issuer + subject pair — never on email or display name. Names only label; they
  re-sync on every sign-in. Old bare-subject mappings carry over only while the named legacy issuer is still the
  current one; across issuers, subjects start fresh.
- Groups map through by name: each value of the groups claim becomes the person's group on the Pi too (Zitadel's
  `admins` and `users` arrive as the Roam groups `admins` and `users`). `SignInFlow.complete` replaces the provider's
  groups of the person on each sign-in, so membership follows the IdP; the *grants* live on the Roam side — give each
  group its role rows (All groups, or a place's Share), and members inherit them. See "Groups and roles" below.
- Deprovisioning does not wait for the next login: roster reconcile ends the sign-ins of identities the issuer no
  longer lists (`revokeIdentity`), from Settings' button or the `pi-roam` command `oidc-reconcile`. Without any
  reconcile, Roam's own rule still ends a sign-in unused for 400 days.

## Install

Use Node 26.15.1 or later. From this checkout, install dependencies and register the folder with a running Pi:

```sh
npm install --ignore-scripts --omit=dev --legacy-peer-deps
pi-roam plugin install "$PWD"
```

Pi Roam supplies its own runtime API. The install above skips development dependencies and avoids asking npm to download the Pi Roam peer package.

Keep the checkout in place. After changing the source, run `pi-roam apply`. This is a preview release.


## Configure (Settings → OIDC sign-in)

| Field | Meaning |
| --- | --- |
| Issuer | The OIDC issuer identifier, `https://<tenant>.zitadel.cloud` (an https URL; discovery runs from it). |
| Client ID / Client secret | The OIDC application at the issuer. The secret is stored through `pi.secrets`, not in the settings row. |
| Scopes | Space-separated scopes; `openid` is added automatically. |
| Name claim | Claim used as the person's display name (`name`). Falls back to `preferred_username`, `given_name`, the subject. |
| Groups claim | Claim naming the person's groups (`groups`). An array or a comma-separated string. |
| Allowed groups / Allowed subjects | Who may sign in. Only a listed subject, or a person with one of the listed groups. With empty lists nobody gets in — unless allowed below. |
| Who may sign in | "Anyone at the issuer" is the explicit opt-in to admit every verified subject without consulting the lists. Off (default) keeps the gate on the lists. |
| Legacy issuer | Optional migration of bare subject keys from an older version. Set this to the issuer that created those bindings, and only while it is still the current issuer. Leave empty for new installations. |
| Create people on first sign-in | On (default): JIT provisioning — the first allowed sign-in makes the person. Off: only identities already linked or reconciled get in. |
| Roster URL | Optional endpoint for authoritative reconcile, answering `{ "members": [ { subject, name, groups? } ] }`. https required (plain http only on loopback). Members pass the same allow-lists as sign-ins do. |

The two secret fields show `•••` once stored and keep their stored value when left empty.

### Config file (headless)

On a machine without opening the page, the same fields can come from the Pi's own config file `oidc.sign-in.json` —
the Pi's config folder (`~/.config/pi/server/<name>/`) or the device-policy layer above it (which wins over the Pi's
own file). Same precedence as usual: defaults, then the file, then whatever Settings itself saved; a field still at
its default lets the file decide. `secret` and `rosterSecret` may sit in the file too (shown as `(set)` by
`pi-roam config check`); a vault reference saved from Settings wins over them.

```json
{ "$schema": "https://pi.dev/schemas/pi-roam-plugin-config.schema.json",
  "issuer": "https://<tenant>.zitadel.cloud", "clientId": "<client id>",
  "scopes": "openid profile", "groupsClaim": "groups", "allowedGroups": ["admins"], "allowAnyone": false }
```

## Zitadel setup

1. In Zitadel, create a **Web** app using **None (PKCE)**, Authorization Code and S256. This setup needs no client secret.
2. Register the exact HTTPS callback, for example `https://roam.example.org/_pi-roam/sign-in/oidc/callback`. Configure that public origin in Pi Roam and keep the native owner link available.
3. Assign your intended project roles to users. Configure a Zitadel [Complement Token action](https://zitadel.com/docs/apis/actions/complement-token) on **Pre Userinfo creation** to emit a flat string array in the ID token, such as `"groups": ["roam-users"]`. Scope the action to this client and its project's role assignments. Zitadel's default structured project-role claim does not have this shape.
4. In Roam's OIDC settings, enter the issuer and client ID, leave Client secret blank, set **Groups claim** to `groups`, and list the allowed role names. Keep **Allow anyone** off. Verify an allowed account and an account with no allowed role.


## Linking an existing account

An owner (or anyone with a working local sign-in) who already has a Roam account attaches their OIDC identity to it:
**Settings → OIDC sign-in → Link this account**. It opens the OIDC round-trip in a tab; when the IdP has verified the
subject, the tab leaves a one-time finishing code, and the Settings tab — still authenticated on the Pi — finishes
the link as its own action, binding the verified subject to that very account. If the identity already belongs to
another account, finishing asks for an explicit transfer; without one the old binding stands. No new person is made,
and linking works even with JIT provisioning switched off. The linked subjects show under the same part.

## Groups and roles

Two halves, one per side. The IdP decides *membership*: the groups claim of a verified sign-in names the person's
groups, replaced wholesale each time they sign in — move someone from `users` to `admins` at the issuer and their
next sign-in follows. The Pi decides *what each group may do*: role rows are given to groups like to people, through
Settings → All groups or a place's Share. So `admins` can hold Admin at Pi while `users` hold Participant, and both
defaults change without touching a single person. Names pass through unchanged; with the groups claim left at
`groups`, each role your Zitadel action emits as a group becomes a Roam group.

## Deprovisioning and reconcile

With a roster URL set, **Reconcile roster now** (or `pi-roam oidc-reconcile` from a terminal):

- makes or keeps the people the issuer lists (`SignInFlow.syncPeople`) — the whole roster is validated first, and
  members pass the same allow-lists as sign-ins do, so one policy governs both paths, and
- ends the sign-ins of identities the issuer no longer lists (`revokeIdentity`) — immediately, without waiting for a
  next login (from a terminal without the page, the command also answers a line on the Pi's socket:
  `{"kind":"command","name":"oidc-reconcile","args":{}}` to `pis/<name>/server.sock`),
- keeps existing bindings: a member already answering to a person is not re-associated by the sync, and a legacy bare
  key that disagrees with its scoped binding only loses its old key's sign-ins — the scoped binding stands until an
  owner links again with an explicit transfer.

Reconciliation is manual. Removing a role or disabling a user in the IdP does not by itself revoke an existing Roam session. The roster must omit the identity, or the identity must fail the configured allow-lists, when reconciliation runs. A still-authorized user can sign in again.

JIT provisioning stays independent: it only ever touches the person behind the subject that is signing in right now.
`syncPeople` enrolls people and their identity rows; group memberships ride each sign-in (`complete` carries the
claims' groups), so reconcile never needs to touch groups.

## Break glass

The owner link is untouched by this plugin: `pi-roam` still prints a fresh one-time owner link, and it signs the
machine's owner in whenever OIDC is down, misconfigured or refusing everyone. Device links and invite links keep
working as before.

## Verify after setup

1. Save Settings, open the Pi in a browser: the sign-in list shows the OIDC row; the round-trip lands signed in.
2. Link a second, already-existing account from its own Settings; the linked subject shows in that account's row.
3. Drop a subject from the roster endpoint, run **Reconcile roster now** (or `pi-roam` server command
   `oidc-reconcile`): the identity loses its sign-ins at once (`revokeIdentity` ends them; the mapping stays, so the
   next sign-in reaches the same person). An identity missing from the roster with a different legacy issuer than
   named is revoked, not carried over.

The plugin ships both tiers of tests: pure-helper and fake-flow cases (`kindServer` tier), and one live case that
boots a real Pi (`testServer`) with the installed sign-in plugin and reconciles against its real `SignInFlow`.

## Notes

- One canonical callback URL serves everything: the start URL redirects to the IdP with it as `redirect_uri`, the
  code exchange recomputes the same value, and the IdP registration holds exactly it. Both handlers accept only
  https origins, or plain http on loopback (`localhost`, `::1`, `127/8`, also in the bracketed and IPv4-mapped forms
  the URL parser produces, like `[::1]` or `::ffff:7f00:1`).
- Reconcile reads the identity list whole (a whole list has no page), so no cap leaves anyone behind; settings saves
  stage both secrets under new vault references and publish fields and references in one commit.
- Each attempt is bound to the browser that started it through a short-lived binding cookie (`Secure` on https
  origins); the callback checks the binding before it consumes the attempt's `state`, so a stray request cannot
  cancel somebody else's pending login.
- A sign-in attempt lives ten minutes and is taken once; a replayed `state` or an expired one asks for a fresh start.
- Discovered issuer metadata is cached for ten minutes.
- Sign-ins still age out after 400 days of non-use (the sign-in plugin's rule).
- Callback and start URLs carry one-time codes in their query; whoever logs request URLs for this Pi should redact
  query strings on the sign-in paths.

## Development

Run `pi-roam plugin check .` after installing the runtime dependencies. To run `npm test`, use the Node runtime from Pi Roam 1.10.0 and make its installed `@earendil-works/pi-roam` package available in the checkout’s `node_modules` so Node can load the test harness.
