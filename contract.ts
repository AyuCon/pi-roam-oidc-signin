// The OIDC sign-in settings kind (`oidc.sign-in.settings`, data only: every facet imports it): the settings of the
// Pi's OIDC sign-in provider — the issuer, its client, how ID-token claims map to people and groups, and who may
// sign in. One seeded thing at Pi. Read for everyone at Viewer; changing it is Admin's (people and agents).
// The secrets (the client's secret, the roster's token) never live here: only their vault references (`secretToken`,
// `secretFor`, `rosterToken`, `rosterFor`) do, their bytes through `pi.secrets`.

import { arr, bool, int, type IdOf, method, obj, opt, str, viewer } from "@earendil-works/pi-roam/v1";
import { messages } from "./messages.ts";
import { oidcSignInPlugin } from "./plugin.ts";

// The plugin's message catalog, for translations (`translations`).
export { messages } from "./messages.ts";

/** At most this many entries in each allow-list. */
export const LIST_MAX = 200;

/** The provider name the sign-in plugin lists its identities and sign-ins under. */
export const OIDC_PROVIDER = "oidc";

/** Where its sign-in routes live, under the sign-in plugin's prefix. */
export const OIDC_PATH = "oidc/";

/** An https issuer identifier or a discovery URL (`https://pi.example.zitadel.cloud`), checked on entry by the server. */
export const Issuer = str({ min: 0, max: 500 });

/** A client id at the issuer. */
export const ClientId = str({ min: 0, max: 200 });

/** An OIDC scope name (`openid`, `profile`). */
export const Scope = str({ min: 1, max: 100, pattern: "^[a-zA-Z0-9_./:-]+$" });

/** Scopes as one space-separated string (`openid profile email`); `openid` is added when missing. */
export const Scopes = str({ min: 0, max: 300, pattern: "^[a-zA-Z0-9_./:-]*( [a-zA-Z0-9_./:-]+)*$" });

/** The name of one ID-token claim (`name`, `preferred_username`, `groups`). */
export const ClaimName = str({ min: 1, max: 100, pattern: "^[a-zA-Z0-9_.-]+$" });

/** A subject or a group name as the IdP names it. */
export const ClaimValue = str({ min: 1, max: 200 });

/** A settings change: only the fields named are changed; an empty `secret` replaces the stored one, none keeps it. */
export const OidcSettingsPatch = obj({
	issuer: opt(Issuer),
	clientId: opt(ClientId),
	secret: opt(str({ max: 4096 })),
	scopes: opt(Scopes),
	nameClaim: opt(ClaimName),
	groupsClaim: opt(ClaimName),
	allowedGroups: opt(arr(ClaimValue, { max: LIST_MAX })),
	allowedSubjects: opt(arr(ClaimValue, { max: LIST_MAX })),
	jitProvisioning: opt(bool()),
	allowAnyone: opt(bool()),
	legacyIssuer: opt(str({ min: 0, max: 500 })),
	rosterUrl: opt(str({ max: 500 })),
	rosterSecret: opt(str({ max: 4096 })),
});

/** The settings as the document stores them (with the vault references, not the secret bytes). */
export const OidcSettingsStored = obj({
	issuer: Issuer,
	clientId: ClientId,
	scopes: Scopes,
	nameClaim: ClaimName,
	groupsClaim: ClaimName,
	allowedGroups: arr(ClaimValue, { max: LIST_MAX }),
	allowedSubjects: arr(ClaimValue, { max: LIST_MAX }),
	jitProvisioning: bool(),
	/** Whether anyone at the issuer may sign in even when no list names them (an explicit opt-in). */
	allowAnyone: bool(),
	legacyIssuer: str({ min: 0, max: 500 }),
	rosterUrl: str({ max: 500 }),
	secretToken: opt(str({ max: 200 })),
	secretFor: opt(str({ max: 200 })),
	rosterToken: opt(str({ max: 200 })),
	rosterFor: opt(str({ max: 200 })),
});

/** A settings change's answer: the subjects linked to the caller now. */
export const LinkedSubjects = obj({ subjects: arr(ClaimValue) });

/** A roster reconcile's answer: how many people the roster named, how many lost their sign-ins. */
export const Reconciled = obj({ persons: int(), revoked: int() });

/** What `linkStart` answers: the one-time link that links the caller's OIDC identity to their account. */
export const LinkStart = obj({ url: str({ min: 1 }) });

/**
 * The OIDC sign-in settings: the issuer, its client and how claims map to people, groups and access, with the
 * methods to change them, reconcile the roster, read the caller's linked subjects and start linking an account.
 */
export const OidcSettingsKind = oidcSignInPlugin.thing("settings", {
	version: 2,
	seed: { name: "OIDC sign-in", input: {} },
	input: obj({}),
	state: {
		issuer: Issuer,
		clientId: ClientId,
		scopes: Scopes,
		nameClaim: ClaimName,
		groupsClaim: ClaimName,
		allowedGroups: arr(ClaimValue, { max: LIST_MAX }),
		allowedSubjects: arr(ClaimValue, { max: LIST_MAX }),
		jitProvisioning: bool(),
		allowAnyone: bool(),
		legacyIssuer: str({ min: 0, max: 500 }),
		rosterUrl: str({ max: 500 }),
		/** Whether a client secret is kept in the vault (its bytes never show). */
		hasSecret: bool(),
	},
	methods: {
		/** Applies `patch` in one commit (secret bytes go to the vault); answers the caller's linked subjects. */
		configure: method(OidcSettingsPatch, LinkedSubjects),
		/** Reads the subjects linked to the caller's person. */
		linked: method(obj({}), LinkedSubjects),
		/** Reconciles the roster from the configured endpoint in one write: people made, stale sign-ins ended. */
		reconcile: method(obj({}), Reconciled),
		/** Starts linking the caller's OIDC identity to their account: a one-time link at `origin`. */
		linkStart: method(obj({ origin: str({ min: 8, max: 500 }) }), LinkStart),
		/** Finishes a finished link as the signed-in caller: binds the verified subject to their own account. */
		linkFinish: method(obj({ code: str({ min: 1, max: 200 }), transfer: opt(bool()) }), LinkedSubjects),
	},
	ticks: {
		read: {
			label: messages.message("tickRead"),
			gives: [
				"issuer",
				"clientId",
				"scopes",
				"nameClaim",
				"groupsClaim",
				"allowedGroups",
				"allowedSubjects",
				"jitProvisioning",
				"allowAnyone",
				"legacyIssuer",
				"rosterUrl",
				"hasSecret",
				"linked",
				"linkStart",
				"linkFinish",
			],
			atLeast: viewer,
		},
		// No rung: Admin's, for people and agents alike.
		edit: { label: messages.message("tickEdit"), gives: ["read", "configure", "reconcile"] },
	},
});

/** An OIDC settings thing's id. */
export type OidcSettingsId = IdOf<typeof OidcSettingsKind>;
