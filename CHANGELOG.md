# Changelog

## [0.1.1]

- Document installing runtime dependencies against an existing Pi Roam installation. Pi Roam 1.10.0 is not available from public npm.

## [0.1.0]

- The settings also read from the Pi's config file `oidc.sign-in.json` (Pi folder, device policy above it), under
  whatever Settings itself saved; a headless machine configures without opening the page.
- The plugin's name is `oidc.sign-in` again (hyphen included), so a rename of an installed copy cannot leave two
  seeded settings things behind.
- Reconcile sends the whole roster to `syncPeople` on every pass (it treats its members as the full list), so a second
  reconcile of the same roster keeps every listed member able to sign in.
- A link code now stands through the conflict check and is spent only on a finished link, so a refused finish retries
  with the same code and an explicit transfer.
- Reconcile keeps existing scoped bindings: the sync retains listed members without reassigning existing identities, and a disagreeing
  legacy key ends its old-key sign-ins without moving the binding — explicit transfers survive later reconciles.
- Settings' Link shows why a link was refused, and the next press finishes it with an explicit transfer.
- Loopback origins also accept the bracketed and IPv4-mapped forms the URL parser produces (`[::1]`,
  `::ffff:7f00:1`).
- First release: a generic OIDC sign-in provider for Pi Roam (Authorization Code + PKCE via `openid-client`, Zitadel
  as the initial target).
- Access starts closed: empty allow-lists admit nobody; "Anyone at the issuer" is an explicit opt-in. Roster reconcile
  applies the same lists, so one policy governs provisioning on both paths.
- Identity maps on the immutable issuer + subject pair (`iss|sub` as the mapping key, per OpenID Connect Core §5.7);
  old bare-subject mappings carry over only while the named legacy issuer is still the current one.
- One canonical callback URL (`/<prefix>/oidc/callback`) for the authorization request, the code exchange and the IdP
  registration; each attempt is bound to its browser by a short-lived binding cookie (`Secure` on https), checked
  before the attempt's `state` is consumed. Linking finishes as an authenticated action in the account's own
  Settings; an identity another account already owns moves only with an explicit transfer.
- Configurable claim-to-group mapping and allow-lists (subjects, groups); JIT provisioning on or off.
- Authoritative roster reconcile (`SignInFlow.syncPeople` plus `revokeIdentity`) independent of JIT and of the next
  login, from the Settings button or the `oidc-reconcile` server command — both entry points share one `readRows`
  reader that reads the identity list whole, so no page cap leaves anyone behind; the whole roster is validated
  before any write, and an intentional empty roster is an explicit empty members list.
- One-time linking of an existing Roam account to an OIDC subject; the local owner link stays the break-glass path.
- Client secret and roster bearer kept through `pi.secrets`; everything else on the plugin's Settings face.
- Security tests pin the checks a forged ID token must not pass: wrong issuer, audience, nonce, state, expiry, and a
  broken signature all refuse.
- Tests cover both tiers: helpers and reconciliation logic on the kind tier, and one live case booting a real Pi with
  the installed sign-in plugin — reconcile runs against the real `SignInFlow`, including legacy carry-over only while
  the named legacy issuer is the current one.
