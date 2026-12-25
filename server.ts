// The OIDC sign-in plugin on the server: the settings value of the one seeded thing (with its vault references), the
// thing that shows and changes it, the OIDC sign-in provider under the sign-in plugin's prefix (browser sign-in,
// account linking, the IdP callback), and the owner's `oidc-reconcile` command. The OIDC dance itself (discovery,
// PKCE, state and nonce, the issuer / audience / signature / expiry checks on the ID token) is done by
// `openid-client`; nothing here parses tokens by hand. JIT provisioning goes through `SignInFlow.complete` (a first
// sign-in makes the person when allowed); authoritative roster reconciliation is separate: `SignInFlow.syncPeople`
// with `revokeIdentity`, run from Settings' button or the `oidc-reconcile` command, independent of anyone's next login.

import {
	arr,
	bool,
	BACKGROUND_CONTEXT,
	type Ctx,
	constant,
	contribute,
	defineFacet,
	epochNow,
	invalid,
	obj,
	opt,
	SIGN_IN_STORAGE,
	str,
} from "@earendil-works/pi-roam/v1";
import { ConfigFiles, configFile, defineConfigFile, OneThing, ServerCommands, thingServer, type HttpRequest, type HttpResponse } from "@earendil-works/pi-roam/v1/server";
import { Secrets } from "@earendil-works/pi-roam/v1/server/secrets";
import { SIGN_IN_PREFIX, SignInFlow, SignInProviders } from "@earendil-works/pi-roam/v1/server/sign-in";
import {
	authorizationCodeGrant,
	buildAuthorizationUrl,
	calculatePKCECodeChallenge,
	ClientSecretBasic,
	type Configuration,
	discovery,
	enableNonRepudiationChecks,
	fetchUserInfo,
	None,
	randomNonce,
	randomPKCECodeVerifier,
	randomState,
} from "openid-client";
import {
	ClaimName,
	ClaimValue,
	ClientId,
	Issuer,
	LIST_MAX,
	type LinkedSubjects,
	OIDC_PATH,
	OIDC_PROVIDER,
	OidcSettingsKind,
	Scopes,
	type OidcSettingsPatch,
	OidcSettingsStored,
	type Reconciled,
} from "./contract.ts";
import { messages } from "./messages.ts";
import { oidcSignInPlugin } from "./plugin.ts";

/** How long an unfinished sign-in attempt waits for its callback, and discovered metadata stays fresh: 10 minutes. */
const TEN_MINUTES_MS = 10 * 60_000;

/** A stored settings row. */
export type OidcStored = {
	issuer: string;
	clientId: string;
	scopes: string;
	nameClaim: string;
	groupsClaim: string;
	allowedGroups: string[];
	allowedSubjects: string[];
	jitProvisioning: boolean;
	allowAnyone: boolean;
	legacyIssuer: string;
	rosterUrl: string;
	secretToken?: string;
	secretFor?: string;
	rosterToken?: string;
	rosterFor?: string;
	/** A plain secret text from the config file, when the vault holds no reference (never stored in the row). */
	fileSecret?: string;
	fileRosterSecret?: string;
};

/** What `oidc.sign-in.json` may name: the same fields Settings shows, plus the two secret texts. */
export type OidcFileSettings = Partial<{
	issuer: string;
	clientId: string;
	secret: string;
	scopes: string;
	nameClaim: string;
	groupsClaim: string;
	allowedGroups: string[];
	allowedSubjects: string[];
	jitProvisioning: boolean;
	allowAnyone: boolean;
	legacyIssuer: string;
	rosterUrl: string;
	rosterSecret: string;
}>;

/** The Pi's own config file for this plugin: layers (device policy over the Pi's folder) that set the same fields Settings shows. */
export const OidcSignInConfigFile = defineConfigFile({
	name: "oidc.sign-in.json",
	format: "json",
	schema: obj({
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
	}),
	display: { "/secret": "present", "/rosterSecret": "present", "/issuer": "value", "/clientId": "value" },
	reporters: [oidcSignInPlugin.id("config")],
});

/** Merges the layers of one observation of the file: the Pi's own folder first, the device policy over it (strongest). */
export function fileLayers(state: { layers: { admin: { kind: string; value?: OidcFileSettings }; pi: { kind: string; value?: OidcFileSettings } } }): OidcFileSettings {
	const of = (layer: { kind: string; value?: OidcFileSettings }): OidcFileSettings =>
		layer.kind === "read" && layer.value !== undefined ? layer.value : {};
	return { ...of(state.layers.pi), ...of(state.layers.admin) };
}

/** The settings in force: defaults, then the config file's fields, then the fields Settings itself saved (one that still equals its default lets the file decide). */
export function effectiveSettings(stored: OidcStored, file: OidcFileSettings | undefined): OidcStored {
	const base = initialSettings();
	const merged: OidcStored = { ...base, allowedGroups: [...base.allowedGroups], allowedSubjects: [...base.allowedSubjects] };
	if (file !== undefined) {
		for (const key of ["issuer", "clientId", "scopes", "nameClaim", "groupsClaim", "legacyIssuer", "rosterUrl"] as const) {
			const value = file[key];
			if (value !== undefined && value.trim() !== "") merged[key] = value.trim();
		}
		if (file.allowedGroups !== undefined) merged.allowedGroups = listed(file.allowedGroups);
		if (file.allowedSubjects !== undefined) merged.allowedSubjects = listed(file.allowedSubjects);
		if (file.jitProvisioning !== undefined) merged.jitProvisioning = file.jitProvisioning;
		if (file.allowAnyone !== undefined) merged.allowAnyone = file.allowAnyone;
		if (file.secret !== undefined && file.secret.trim() !== "") merged.fileSecret = file.secret.trim();
		if (file.rosterSecret !== undefined && file.rosterSecret.trim() !== "") merged.fileRosterSecret = file.rosterSecret.trim();
	}
	const sameList = (each: readonly string[], other: readonly string[]): boolean => each.length === other.length && each.every((one, at) => one === other[at]);
	if (stored.issuer !== "" && stored.issuer !== base.issuer) merged.issuer = stored.issuer;
	if (stored.clientId !== "" && stored.clientId !== base.clientId) merged.clientId = stored.clientId;
	if (stored.scopes !== base.scopes) merged.scopes = stored.scopes;
	if (stored.nameClaim !== base.nameClaim) merged.nameClaim = stored.nameClaim;
	if (stored.groupsClaim !== base.groupsClaim) merged.groupsClaim = stored.groupsClaim;
	if (!sameList(stored.allowedGroups, base.allowedGroups)) merged.allowedGroups = [...stored.allowedGroups];
	if (!sameList(stored.allowedSubjects, base.allowedSubjects)) merged.allowedSubjects = [...stored.allowedSubjects];
	if (stored.jitProvisioning !== base.jitProvisioning) merged.jitProvisioning = stored.jitProvisioning;
	if (stored.allowAnyone !== base.allowAnyone) merged.allowAnyone = stored.allowAnyone;
	if (stored.legacyIssuer !== "" && stored.legacyIssuer !== base.legacyIssuer) merged.legacyIssuer = stored.legacyIssuer;
	if (stored.rosterUrl !== "" && stored.rosterUrl !== base.rosterUrl) merged.rosterUrl = stored.rosterUrl;
	if (stored.secretToken !== undefined && stored.secretFor !== undefined) {
		merged.secretToken = stored.secretToken;
		merged.secretFor = stored.secretFor;
	}
	if (stored.rosterToken !== undefined && stored.rosterFor !== undefined) {
		merged.rosterToken = stored.rosterToken;
		merged.rosterFor = stored.rosterFor;
	}
	return merged;
}

/** The settings as readers see them (the vault references folded into one `hasSecret`). */
export type ShownSettings = {
	readonly issuer: string;
	readonly clientId: string;
	readonly scopes: string;
	readonly nameClaim: string;
	readonly groupsClaim: string;
	readonly allowedGroups: readonly string[];
	readonly allowedSubjects: readonly string[];
	readonly jitProvisioning: boolean;
	readonly allowAnyone: boolean;
	readonly legacyIssuer: string;
	readonly rosterUrl: string;
	readonly hasSecret: boolean;
};

/** The starting settings: sane claim names, JIT on; empty allow-lists admit nobody until `allowAnyone` is set or a name appears in a list. */
export function initialSettings(): OidcStored {
	return {
		issuer: "",
		clientId: "",
		scopes: "openid profile",
		nameClaim: "name",
		groupsClaim: "groups",
		allowedGroups: [],
		allowedSubjects: [],
		jitProvisioning: true,
		allowAnyone: false,
		legacyIssuer: "",
		rosterUrl: "",
	};
}

/** The stored row as readers see it: each missing piece from an older row falls back to its default, so every shown member answers. */
export function shownSettings(stored: OidcStored): ShownSettings {
	const base = initialSettings();
	const row = stored ?? base;
	return {
		issuer: row.issuer ?? base.issuer,
		clientId: row.clientId ?? base.clientId,
		scopes: row.scopes ?? base.scopes,
		nameClaim: row.nameClaim ?? base.nameClaim,
		groupsClaim: row.groupsClaim ?? base.groupsClaim,
		allowedGroups: row.allowedGroups ?? base.allowedGroups,
		allowedSubjects: row.allowedSubjects ?? base.allowedSubjects,
		jitProvisioning: row.jitProvisioning ?? base.jitProvisioning,
		allowAnyone: row.allowAnyone ?? base.allowAnyone,
		legacyIssuer: row.legacyIssuer ?? base.legacyIssuer,
		rosterUrl: row.rosterUrl ?? base.rosterUrl,
		hasSecret: row.secretToken !== undefined && row.secretFor !== undefined,
	};
}

/** The scopes to ask for: `typed` with `openid` first — a request without `openid` is no OIDC request at all. */
export function scopesWith(typed: string): string {
	const parts = typed.split(/\s+/).filter((each) => each !== "");
	return parts.includes("openid") ? parts.join(" ") : ["openid", ...parts].join(" ");
}

/** One claim's text value; `undefined` when the claim is absent, empty or no string. */
export function claimText(claims: Record<string, unknown>, name: string): string | undefined {
	const value = claims[name];
	return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
}

/** The groups a claim names: an array of texts, one comma-separated text, else none. */
export function groupsFromClaim(claims: Record<string, unknown>, name: string): string[] {
	const value = claims[name];
	if (Array.isArray(value)) return value.filter((each): each is string => typeof each === "string" && each !== "");
	if (typeof value === "string")
		return value
			.split(",")
			.map((each) => each.trim())
			.filter((each) => each !== "");
	return [];
}

/** Whether the person behind an ID token may sign in: `allowAnyone` (an explicit opt-in) admits everyone at the issuer; else the subject itself or one of its groups must be named — with both lists empty and no opt-in, nobody may. */
export function allowedFor(
	settings: Pick<ShownSettings, "allowedGroups" | "allowedSubjects" | "allowAnyone">,
	subject: string,
	groups: readonly string[],
): boolean {
	if (settings.allowAnyone) return true;
	if (settings.allowedSubjects.includes(subject)) return true;
	return groups.some((group) => settings.allowedGroups.includes(group));
}

/** Copies the claims `extra` names that `claims` lacks (or holds empty); existing claims and `sub` always stand. Lets a userinfo answer fill only what the ID token left out. */
export function mergeMissingClaims(claims: Record<string, unknown>, extra: Record<string, unknown>): void {
	for (const [name, value] of Object.entries(extra)) {
		if (name === "sub") continue;
		const has = claims[name];
		const empty = has === undefined || has === "" || (typeof has === "string" && has.trim() === "");
		if (empty && value !== undefined && value !== null) claims[name] = value;
	}
}

/** The display name for a person behind an ID token: the configured claim, then the usual ones, then the subject. Mapping itself never uses names — it keys on the immutable subject. */
export function displayName(claims: Record<string, unknown>, nameClaim: string, subject: string): string {
	return claimText(claims, nameClaim) ?? claimText(claims, "preferred_username") ?? claimText(claims, "given_name") ?? subject;
}

/** A sign-in's label from the browser's `User-Agent`: at most a few words. */
export function browserLabel(agent: string | null): string {
	if (agent === null) return "";
	return agent
		.split(/[\s()]+/)
		.filter((each) => each !== "")
		.slice(0, 3)
		.join(" ")
		.slice(0, 120);
}

/** Applies a patch's named fields to `stored`, each checked on the way in; lists are trimmed, emptied, deduplicated. */
export function applyPatch(stored: OidcStored, patch: OidcSettingsPatch): void {
	if (patch.issuer !== undefined) {
		const issuer = patch.issuer.trim();
		let url: URL;
		try {
			url = new URL(issuer);
		} catch {
			throw invalid("args", `oidc-sign-in: ${JSON.stringify(patch.issuer)} is no issuer URL`, {
				message: messages.message("issuer"),
			});
		}
		if (url.protocol !== "https:")
			throw invalid("args", "oidc-sign-in: the issuer must be an https: URL", { message: messages.message("issuer") });
		if (issuer !== "") stored.issuer = issuer;
	}
	if (patch.clientId !== undefined) {
		const clientId = patch.clientId.trim();
		if (clientId === "") throw invalid("args", "oidc-sign-in: the client id must not be empty");
		stored.clientId = clientId;
	}
	if (patch.scopes !== undefined) stored.scopes = scopesWith(patch.scopes.trim());
	if (patch.nameClaim !== undefined && patch.nameClaim.trim() !== "") stored.nameClaim = patch.nameClaim.trim();
	if (patch.groupsClaim !== undefined && patch.groupsClaim.trim() !== "") stored.groupsClaim = patch.groupsClaim.trim();
	if (patch.allowedGroups !== undefined) stored.allowedGroups = listed(patch.allowedGroups);
	if (patch.allowedSubjects !== undefined) stored.allowedSubjects = listed(patch.allowedSubjects);
	if (patch.jitProvisioning !== undefined) stored.jitProvisioning = patch.jitProvisioning;
	if (patch.allowAnyone !== undefined) stored.allowAnyone = patch.allowAnyone;
	if (patch.legacyIssuer !== undefined) stored.legacyIssuer = checkedUrl("legacy issuer", patch.legacyIssuer);
	if (patch.rosterUrl !== undefined) stored.rosterUrl = checkedUrl("roster", patch.rosterUrl);
}

/** A secondary URL: https, or plain http only on loopback (where a roster file often lives); empty clears it. */
function checkedUrl(field: string, value: string): string {
	const typed = value.trim();
	if (typed === "") return "";
	let url: URL;
	try {
		url = new URL(typed);
	} catch {
		throw invalid("args", `oidc-sign-in: ${JSON.stringify(value)} is no ${field} URL`);
	}
	if (!originAllowed(url)) throw invalid("args", `oidc-sign-in: the ${field} URL must be https (or loopback http)`);
	return typed;
}

/** Cleans a list of subjects or groups: trimmed, empties dropped, duplicates dropped, bounded. */
function listed(values: readonly string[]): string[] {
	const kept = [...new Set(values.map((each) => each.trim()).filter((each) => each !== ""))];
	if (kept.length > LIST_MAX) throw invalid("args", `oidc-sign-in: at most ${LIST_MAX} entries`);
	return kept;
}

/** One unfinished sign-in: its checks, its browser binding, and whom a link is for (none: a plain sign-in). */
export type Attempt = {
	readonly state: string;
	readonly nonce: string;
	readonly verifier: string;
	readonly binding: string;
	readonly person?: string;
	readonly at: number;
};

/** The cookie that carries an attempt's browser binding between the start and the callback. */
export const BIND_COOKIE = "pi_oidc_bind";

/** The unfinished attempts, keyed by their `state`: each is taken once, and ages out after ten minutes. */
export class Attempts {
	readonly #byState = new Map<string, Attempt>();

	/** Opens an attempt: with `person` it links that account; without one it starts a plain sign-in. */
	open(person?: string): Attempt {
		this.#prune();
		const attempt: Attempt = {
			state: randomState(),
			nonce: randomNonce(),
			verifier: randomPKCECodeVerifier(),
			binding: randomNonce(),
			at: epochNow(),
			...(person === undefined ? {} : { person }),
		};
		this.#byState.set(attempt.state, attempt);
		return attempt;
	}

	/** Looks at the attempt of this `state` without consuming it (the binding cookie is checked before the attempt is spent). */
	peek(state: string): Attempt | undefined {
		this.#prune();
		const attempt = this.#byState.get(state);
		if (attempt === undefined) return undefined;
		return epochNow() - attempt.at < TEN_MINUTES_MS ? attempt : undefined;
	}

	/** Takes the attempt of this `state` once (a replay is a miss); an expired one is a miss too. */
	take(state: string): Attempt | undefined {
		this.#prune();
		const attempt = this.#byState.get(state);
		if (attempt === undefined) return undefined;
		this.#byState.delete(state);
		return epochNow() - attempt.at < TEN_MINUTES_MS ? attempt : undefined;
	}

	#prune(): void {
		for (const [state, attempt] of this.#byState) {
			if (epochNow() - attempt.at >= TEN_MINUTES_MS) this.#byState.delete(state);
		}
	}
}

/** The settings value of the seeded thing: one row per Pi, persisted with its thing; secret bytes live in the vault, only their references here. */
const SettingsValue = oidcSignInPlugin.thingValue(OidcSettingsKind, "config", {
	version: 1,
	schema: OidcSettingsStored,
	empty: initialSettings(),
});

/** What a list handle reads: its rows. */
type ListHandle<Row> = { readonly value: { readonly rows: readonly Row[] } };

/** What this plugin calls on `SignInFlow`. */
export type FlowLike = {
	readonly identities: {
		readonly ofProvider: unknown;
		readonly ofPerson: unknown;
	};
	syncPeople(
		args: {
			source: { plugin: string; provider: string; scope: string };
			exclude?: string;
			members: { subject: string; name: string }[];
		},
		ctx?: Ctx,
	): Promise<unknown> | unknown;
	complete(args: Record<string, unknown>, ctx?: Ctx): Promise<{ readonly kind: string; readonly person?: string; readonly reason?: string; readonly issued?: { readonly signIn: unknown; readonly token: string } }> | { readonly kind: string };
	identify(args: { provider: string; subject: string; person: string }, ctx?: Ctx): Promise<unknown> | unknown;
	personOf(args: { provider: string; subject: string }, ctx?: Ctx): Promise<string | null> | string | null;
	revokeIdentity(args: { provider: string; subject: string }, ctx?: Ctx): Promise<unknown> | unknown;
};

/** Reads one query member's rows for `params` (the host's list handle, read whole). */
type RowsReader = (handle: unknown, params: Record<string, unknown>) => ListHandle<IdentityRow>;

/** An identity row of `SignInFlow.identities`. */
export type IdentityRow = { readonly provider: string; readonly subject: string; readonly person: string };

/** Reads the identity rows of one `SignInFlow.identities` query member whole, as both reconcile entry points need it: a whole list has no page, so no cap leaves rows behind. */
export function readRows(self: { list(name: string, joins: readonly [unknown, Record<string, unknown>]): unknown }): RowsReader {
	return (handle, params) => self.list("reconciled", [[handle, params]]) as unknown as ListHandle<IdentityRow>;
}

/** Whether an origin may serve this Pi's sign-in pages and roster: https, or plain http only on a true loopback host. */
export function originAllowed(url: URL): boolean {
	if (url.protocol === "https:") return true;
	if (url.protocol !== "http:") return false;
	// A bracketed IPv6 host comes from the URL parser as `[::1]`; the loopback names compare without brackets.
	const host = url.hostname.replace(/^\[(.*)\]$/, "$1");
	return loopbackHost(host);
}

export default defineFacet((host, self) => {
	const attempts = new Attempts();
	const linksFinishing = new Set<string>();
	// The Pi's config file feeds the same fields Settings shows, under whatever Settings itself saved: declared here,
	// read where the routes live (the provider facet attaches with the first sign-in use).
	self.contribute(ConfigFiles, [OidcSignInConfigFile]);

	thingServer(host, OidcSettingsKind, {
		values: [SettingsValue],
		implement: ({ thing, self }) => {
			const held = SettingsValue.at(self, thing);
			// One derived row per shown part: the arrows below hand the watchables to Chord, which follows them live.
			const part = <P extends keyof ShownSettings>(name: P) =>
				self.derive([held.value], ([stored]) => shownSettings(stored)[name]);
			// Methods resolve the sign-in flow through their own context (the factory's `self` stays for lists and derives).
			const linkedOf = async (ctx: Ctx): Promise<LinkedSubjects> => {
				const me = ctx.principal as { kind: string; person: string } | undefined;
				if (me?.kind !== "person") return { subjects: [] };
				try {
					const flow = (await ctx.get(SignInFlow, {})) as unknown as FlowLike;
					const list = self.list("linked", [[flow.identities.ofPerson, { person: me.person }]], {
						first: LIST_MAX,
					}) as unknown as ListHandle<IdentityRow>;
					return { subjects: list.value.rows.map((row) => row.subject) };
				} catch {
					// No sign-in plugin served yet: nobody is linked rather than the save failing.
					return { subjects: [] };
				}
			};
			return {
				issuer: () => part("issuer"),
				clientId: () => part("clientId"),
				scopes: () => part("scopes"),
				nameClaim: () => part("nameClaim"),
				groupsClaim: () => part("groupsClaim"),
				allowedGroups: () => part("allowedGroups"),
				allowedSubjects: () => part("allowedSubjects"),
				jitProvisioning: () => part("jitProvisioning"),
				allowAnyone: () => part("allowAnyone"),
				legacyIssuer: () => part("legacyIssuer"),
				rosterUrl: () => part("rosterUrl"),
				hasSecret: () => part("hasSecret"),
				configure: async (patch, ctx) => {
					// Checks first on a throwaway copy; then both secrets are staged in the vault under new
					// references; then one commit publishes the fields and the references together. A failure at any
					// step leaves the previous row (fields and references) intact and paired.
					applyPatch({ ...held.value.value }, patch);
					const staged = await stagedSecrets(thing, patch, ctx);
					await held.update(
						(current) => {
							const next: OidcStored = { ...current };
							applyPatch(next, patch);
							return { ...next, ...staged };
						},
						ctx,
					);
					return await linkedOf(ctx);
				},
				linked: (_args, ctx) => linkedOf(ctx),
				reconcile: async (_args, ctx) => reconcileNow(held.value.value, (await ctx.get(SignInFlow, {})) as unknown as FlowLike, readRows(self), ctx),
				linkStart: ({ origin }, ctx) => {
					const url = new URL(origin);
					if (!originAllowed(url))
						throw invalid("args", `oidc-sign-in: ${JSON.stringify(origin)} is no https or loopback origin`);
					const me = ctx.principal as { kind: string; person: string } | undefined;
					const attempt = attempts.open(me?.kind === "person" ? me.person : undefined);
					// The same canonical start URL, with the one-time code naming whom to link.
					return { url: `${url.origin}${SIGN_IN_PREFIX}${OIDC_PATH}?pi=${attempt.state}` };
				},
				linkFinish: async ({ code, transfer }, ctx) => {
					// The code stands through the conflict check, so a refused finish retries with the very same code.
					const finished = peekCompletedLink(code);
					if (finished === undefined) throw invalid("args", "oidc-sign-in: this link code is spent or gone");
					if (linksFinishing.has(code)) throw invalid("conflict", "oidc-sign-in: this link is already being finished");
					linksFinishing.add(code);
					try {
						const flow = (await ctx.get(SignInFlow, {})) as unknown as FlowLike;
						await finishLink(flow, finished, ctx.principal as { kind: string; person: string } | undefined, transfer, ctx);
						takeCompletedLink(code);
					} finally {
						linksFinishing.delete(code);
					}
					return await linkedOf(ctx);
				},
			};
		},
	});

	// The sign-in provider and the owner's command: both read the seeded thing's value and share the attempt store.
	contribute(host, oidcSignInPlugin.id("provider"), (self) => {
		// Handles taken in the factory stay valid after it settles: the routes and the command read through them.
		const oneThing = self.get(OneThing, { kind: OidcSettingsKind.name });
		const flow = self.get(SignInFlow, {});
		// Read the file where the routes live: the provider facet attaches with the first sign-in use, and its reader
		// feeds `read` from then on. Test tiers that stand in for the host without the config reader keep the plain row.
		let fileCfg: OidcFileSettings | undefined;
		try {
			const fileHandle = configFile(self, OidcSignInConfigFile);
			self.on(self.follow(fileHandle.attach), ({ value: state }) => {
				fileCfg = fileLayers(state as Parameters<typeof fileLayers>[0]);
				const heldOut = [state.layers.admin, state.layers.pi].some((layer) => layer.kind === "unreadable");
				try {
					fileHandle.report({ generation: state.generation, reporter: oidcSignInPlugin.id("config"), entries: [{ at: "/", status: heldOut ? "held" : "applied" }] });
				} catch {
					// A report only answers `pi-roam config check`; the merged settings stand without it.
				}
			});
		} catch {
			// No config reader here: the Settings row and the defaults still answer.
		}
		const readStored = (): OidcStored => {
			try {
				const thing = oneThing.thing.value;
				if (thing === "") return initialSettings();
				return SettingsValue.at(self, thing).value.value;
			} catch {
				return initialSettings();
			}
		};
		const read = (): OidcStored => effectiveSettings(readStored(), fileCfg);
		self.contribute(SignInProviders, {
			name: OIDC_PROVIDER,
			title: messages.message("providerTitle"),
			routes: {
				// One canonical start URL (a `pi` code names whose account to link); the IdP always returns to the callback URL.
				"GET /": async (request: HttpRequest, ctx: Ctx) => startSignIn(read, attempts, request, ctx),
				"GET /callback": async (request: HttpRequest, ctx: Ctx) => callback(read, attempts, request, ctx),
			},
		});
		self.contribute(ServerCommands, {
			name: "oidc-reconcile",
			run: async () => reconcileNow(read(), flow as unknown as FlowLike, readRows(self), BACKGROUND_CONTEXT as Ctx),
		});
	});
});

/** Writes `patch`'s present secrets through the vault under `thing` and answers the references one commit should publish. */
async function stagedSecrets(thing: string, patch: OidcSettingsPatch, ctx: Ctx): Promise<Partial<OidcStored>> {
	const bytesOf = (value: string | undefined): Uint8Array | undefined =>
		value === undefined || value.trim() === "" ? undefined : new TextEncoder().encode(value.trim());
	const client = bytesOf(patch.secret);
	const roster = bytesOf(patch.rosterSecret);
	if (client === undefined && roster === undefined) return {};
	const secrets = await ctx.get(Secrets, {});
	const staged: Partial<OidcStored> = {};
	if (client !== undefined) {
		staged.secretToken = await secrets.put({ thing, value: client });
		staged.secretFor = thing;
	}
	if (roster !== undefined) {
		staged.rosterToken = await secrets.put({ thing, value: roster });
		staged.rosterFor = thing;
	}
	return staged;
}

/** Starts a browser's OIDC sign-in (or a link, when the one-time code names its person): a redirect to the provider that leaves the attempt's browser binding in a cookie for the callback to match. */
async function startSignIn(read: () => OidcStored, attempts: Attempts, request: HttpRequest, ctx: Ctx): Promise<HttpResponse> {
	if (!requestOriginOk(request)) return notice(request, messages("failed"));
	const stored = read();
	const settings = shownSettings(stored);
	if (settings.issuer === "" || settings.clientId === "") return notice(request, messages("notConfigured"));
	const attempt = attempts.open(linkedPerson(attempts, request.query.get("pi")));
	const redirect = callbackUrl(request);
	try {
		const config = await configured(settings, redirect, await secretText(stored, ctx));
		const url = buildAuthorizationUrl(config, {
			client_id: settings.clientId,
			redirect_uri: redirect,
			response_type: "code",
			scope: scopesWith(settings.scopes),
			state: attempt.state,
			nonce: attempt.nonce,
			code_challenge: await calculatePKCECodeChallenge(attempt.verifier),
			code_challenge_method: "S256",
		});
		return {
			kind: "redirect",
			to: url.toString(),
			status: 302,
			headers: {
				"set-cookie": `${BIND_COOKIE}=${attempt.binding}; Path=/; SameSite=Lax; Max-Age=600; HttpOnly${
					request.origin.startsWith("https:") ? "; Secure" : ""
				}`,
			},
		};
	} catch {
		return notice(request, messages("failed"));
	}
}

/** The IdP's callback: finishes the attempt's sign-in (or links its person), then hands the browser its token. */
async function callback(read: () => OidcStored, attempts: Attempts, request: HttpRequest, ctx: Ctx): Promise<HttpResponse> {
	if (!requestOriginOk(request)) return notice(request, messages("failed"));
	const stored = read();
	const settings = shownSettings(stored);
	const state = request.query.get("state");
	const found = state === null ? undefined : attempts.peek(state);
	if (found === undefined) return notice(request, messages("failed"));
	// The attempt belongs to the browser that started it: its binding cookie must come back before the attempt is spent.
	if (!bindingOk(request.headers.get("cookie"), found.binding)) return notice(request, messages("failed"));
	const attempt = attempts.take(state as string);
	if (attempt === undefined) return notice(request, messages("failed"));
	let claims: Record<string, unknown> | undefined;
	let groups: string[] = [];
	try {
		const redirect = callbackUrl(request);
		const config = await configured(settings, redirect, await secretText(stored, ctx));
		const current = new URL(`${request.origin}${request.path}?${request.query.toString()}`);
		const tokens = await authorizationCodeGrant(config, current, {
			expectedState: attempt.state,
			expectedNonce: attempt.nonce,
			pkceCodeVerifier: attempt.verifier,
			idTokenExpected: true,
		});
		const granted = tokens.claims() as Record<string, unknown> | undefined;
		if (granted !== undefined) {
			claims = { ...granted };
			groups = groupsFromClaim(granted, settings.groupsClaim);
			// Some IdPs (Zitadel among them) keep profile claims off the ID token: fetch them from the userinfo
			// endpoint when the token named none, so people get their real names. Mapping still keys on iss + sub alone.
			const named = claimText(claims, settings.nameClaim) ?? claimText(claims, "preferred_username") ?? claimText(claims, "given_name");
			const accessToken = tokens.access_token;
			if (named === undefined && typeof accessToken === "string" && typeof claims.sub === "string") {
				try {
					mergeMissingClaims(claims, (await fetchUserInfo(config, accessToken, claims.sub, { allowMultivalued: true })) as Record<string, unknown>);
				} catch {
					// A missing userinfo answer leaves the ID-token claims standing as they are.
				}
			}
		}
	} catch {
		return notice(request, messages("failed"));
	}
	const subject = claims === undefined ? undefined : claimText(claims, "sub");
	if (claims === undefined || subject === undefined) return notice(request, messages("failed"));
	if (!allowedFor(settings, subject, groups)) return notice(request, messages("refused"));
	const flow = await ctx.get(SignInFlow, {});
	// Identity maps on the verified issuer and subject together: the same subject text at another issuer is another person.
	const issuer = claimText(claims, "iss") ?? settings.issuer;
	const identity = await currentSubject(flow as unknown as FlowLike, issuer, settings.legacyIssuer, subject, ctx);
	if (attempt.person !== undefined) {
		// Linking finishes as an authenticated action on the Pi: hand the verified identity to the account's own Settings.
		const code = openCompletedLink({ subject: identity, person: attempt.person });
		return {
			kind: "html",
			body: pageWith(messages("linkedOk"), request.nonce, `try{localStorage.setItem("pi_oidc_link", ${JSON.stringify(code)});}catch(e){}`),
		};
	}
	const done = await flow.complete(
		{
			provider: OIDC_PROVIDER,
			subject: identity,
			name: displayName(claims, settings.nameClaim, subject),
			makes: settings.jitProvisioning ? "person" : "none",
			groups,
			label: browserLabel(request.headers.get("user-agent")),
			kind: "browser",
		},
		ctx,
	);
	if (done.kind !== "signed-in") return notice(request, messages(done.reason === "removed" ? "refused" : "failed"));
	return { kind: "html", body: landingPage(request, done.issued?.token ?? "") };
}

/** The roster's reconcile: people named by the roster endpoint in one write, stale identities' sign-ins ended — independent of anyone's next login. */
export async function reconcileNow(stored: OidcStored, flow: FlowLike, rows: RowsReader, ctx?: Ctx): Promise<Reconciled> {
	const settings = shownSettings(stored);
	if (settings.rosterUrl === "") throw invalid("args", "oidc-sign-in: no roster URL is set");
	const headers: Record<string, string> = { accept: "application/json" };
	// The roster endpoint may sit behind the same issuer: its bearer comes from the vault too.
	if (stored.rosterToken !== undefined && stored.rosterFor !== undefined && ctx !== undefined) {
		const secrets = await ctx.get(Secrets, {});
		const bytes = await secrets.get({ thing: stored.rosterFor, token: stored.rosterToken });
		headers.authorization = `Bearer ${new TextDecoder().decode(bytes)}`;
	} else if (stored.fileRosterSecret !== undefined) headers.authorization = `Bearer ${stored.fileRosterSecret}`;
	const answer = await fetch(settings.rosterUrl, { headers });
	if (!answer.ok) throw invalid("args", `oidc-sign-in: the roster answered ${answer.status}`);
	// Validate the whole roster before any write: a malformed answer must not revoke anyone.
	const listed = rosterMembers(await answer.json()).filter((member) => allowedFor(settings, member.subject, member.groups));
	const args = ctx === undefined ? [] : [ctx];
	const members = listed.map((member) => ({ subject: mappedSubject(settings.issuer, member.subject), name: member.name }));
	const listedSubjects = new Set(members.map((member) => member.subject));
	const identityRows = rows(flow.identities.ofProvider, { provider: OIDC_PROVIDER }).value.rows;
	// A mapping made before issuers entered the key steps over first — only while a legacy issuer is named, only onto a
	// scoped key nothing answers yet, and only for a listed member. An existing scoped binding (sign-in or explicit
	// transfer) wins; a disagreement is left for the owners to resolve by linking with a transfer.
	const legacyNamed = settings.legacyIssuer !== "" && settings.legacyIssuer === settings.issuer;
	for (const row of identityRows) {
		if (!legacyNamed || listedSubjects.has(row.subject)) continue;
		const scoped = mappedSubject(settings.issuer, row.subject);
		if (!listedSubjects.has(scoped)) continue;
		if ((await flow.personOf({ provider: OIDC_PROVIDER, subject: scoped }, ...args)) === null)
			await flow.identify({ provider: OIDC_PROVIDER, subject: scoped, person: row.person }, ...args);
	}
	// Then the sync sees the whole roster every pass: `syncPeople` treats its members as the full list, and a second
	// pass over the same roster changes nothing — each listed member stays enrolled and each existing binding stands.
	await flow.syncPeople(
		{ source: { plugin: oidcSignInPlugin.name, provider: OIDC_PROVIDER, scope: "members" }, members },
		...args,
	);
	// Finally every key the roster does not list loses its sign-ins, legacy keys included; their mappings stay, so a
	// later sign-in reaches the same person under the scoped key.
	let revoked = 0;
	for (const row of identityRows) {
		if (listedSubjects.has(row.subject)) continue;
		await flow.revokeIdentity({ provider: OIDC_PROVIDER, subject: row.subject }, ...args);
		revoked += 1;
	}
	return { persons: members.length, revoked };
}

/** Validates a roster answer whole: its `members` array, each member with a subject, a name and optional groups; an intentionally empty roster is an empty array. */
export function rosterMembers(body: unknown): { subject: string; name: string; groups: string[] }[] {
	const listed = (body as { members?: unknown } | null)?.members;
	if (!Array.isArray(listed)) throw invalid("args", "oidc-sign-in: the roster answer names no members array");
	const members: { subject: string; name: string; groups: string[] }[] = [];
	for (const member of listed as unknown[]) {
		const row = member as { subject?: unknown; name?: unknown } | null;
		if (
			row === null ||
			typeof row !== "object" ||
			typeof row.subject !== "string" ||
			row.subject.trim() === "" ||
			typeof row.name !== "string" ||
			row.name.trim() === ""
		)
			throw invalid("args", "oidc-sign-in: every roster member needs a subject and a name");
		members.push({
			subject: row.subject.trim(),
			name: row.name.trim(),
			groups: groupsFromClaim(row as Record<string, unknown>, "groups"),
		});
	}
	return members;
}

/** An identity's mapping key: the verified issuer and subject together, so one subject text at two issuers never lands on one account. */
export function mappedSubject(issuer: string, subject: string): string {
	return `${issuer}|${subject}`;
}

/** Whether a callback's cookies carry this attempt's browser binding. */
export function bindingOk(cookieHeader: string | null, binding: string): boolean {
	if (cookieHeader === null) return false;
	const wanted = `${BIND_COOKIE}=${binding}`;
	return cookieHeader.split(";").some((each) => each.trim() === wanted);
}

/** The subject to map on: the issuer-scoped one. A mapping made before issuers entered the key steps over only while the named legacy issuer is still the current one — a subject at a different issuer never inherits an account. */
export async function currentSubject(
	flow: FlowLike,
	issuer: string,
	legacyIssuer: string,
	subject: string,
	ctx?: Ctx,
): Promise<string> {
	const scoped = mappedSubject(issuer, subject);
	try {
		if ((await flow.personOf({ provider: OIDC_PROVIDER, subject: scoped }, ...(ctx === undefined ? [] : [ctx]))) !== null) return scoped;
		if (legacyIssuer !== "" && legacyIssuer === issuer) {
			const legacy = await flow.personOf({ provider: OIDC_PROVIDER, subject }, ...(ctx === undefined ? [] : [ctx]));
			if (legacy !== null) await flow.identify({ provider: OIDC_PROVIDER, subject: scoped, person: legacy }, ...(ctx === undefined ? [] : [ctx]));
		}
	} catch {
		// A cold or missing store reads as no mapping; the caller's own write still maps.
	}
	return scoped;
}

/** Reads the client's secret text: the vault's bytes at the kept reference, else the config file's plain text. */
async function secretText(stored: OidcStored, ctx: Ctx): Promise<string | undefined> {
	if (stored.secretToken !== undefined && stored.secretFor !== undefined) {
		try {
			const secrets = await ctx.get(Secrets, {});
			const bytes = await secrets.get({ thing: stored.secretFor, token: stored.secretToken });
			return new TextDecoder().decode(bytes);
		} catch {
			return stored.fileSecret;
		}
	}
	return stored.fileSecret;
}

/** Whom a link's one-time code names: the person of its still-fresh attempt. */
function linkedPerson(attempts: Attempts, code: string | null): string | undefined {
	return code === null ? undefined : attempts.take(code)?.person;
}

/** A verified link waiting to be finished as an authenticated action: whom the IdP confirmed, for which account. */
export type FinishedLink = { readonly subject: string; readonly person: string };

const completedLinks = new Map<string, FinishedLink & { readonly at: number }>();

/** Keeps a verified link for ten minutes and answers its one-time finishing code. */
export function openCompletedLink(finished: FinishedLink): string {
	const now = epochNow();
	for (const [code, held] of completedLinks) if (now - held.at >= TEN_MINUTES_MS) completedLinks.delete(code);
	const code = randomNonce();
	completedLinks.set(code, { ...finished, at: now });
	return code;
}

/** Who a finished link binds to: the very account that started it, or a refusal. A subject already bound elsewhere moves to this account — the caller's own act. */
export function finishLinkBinding(finished: FinishedLink, me: { kind: string; person: string } | undefined): { subject: string; person: string } {
	if (me?.kind !== "person") throw invalid("auth", "oidc-sign-in: only a signed-in person finishes a link");
	if (finished.person !== me.person) throw invalid("auth", "oidc-sign-in: only the account that started the link may finish it");
	return { subject: finished.subject, person: me.person };
}

/** Finishes a verified link against the flow: binds the subject to the initiating account; an identity another account already owns moves only with an explicit transfer. */
export async function finishLink(
	flow: FlowLike,
	finished: FinishedLink,
	me: { kind: string; person: string } | undefined,
	transfer: boolean | undefined,
	ctx?: Ctx,
): Promise<void> {
	const binding = finishLinkBinding(finished, me);
	const args = ctx === undefined ? [] : [ctx];
	const owner = await flow.personOf({ provider: OIDC_PROVIDER, subject: binding.subject }, ...args);
	if (owner !== null && owner !== binding.person && transfer !== true)
		throw invalid("conflict", "oidc-sign-in: this identity is already linked to another account; finish it with a transfer to move it");
	await flow.identify({ provider: OIDC_PROVIDER, subject: binding.subject, person: binding.person }, ...args);
}

/** Reads a verified link without consuming it: a refused finish may retry with the same code until it succeeds. */
export function peekCompletedLink(code: string): FinishedLink | undefined {
	const held = completedLinks.get(code);
	if (held === undefined) return undefined;
	return epochNow() - held.at < TEN_MINUTES_MS ? { subject: held.subject, person: held.person } : undefined;
}

/** Consumes a verified link after its finish succeeded; a spent or gone code is a miss. */
export function takeCompletedLink(code: string): FinishedLink | undefined {
	const held = peekCompletedLink(code);
	completedLinks.delete(code);
	return held;
}

const LOOPBACK_V4 = /^127\.(\d{1,3}\.){2}\d{1,3}$/;

/** Whether a bare hostname is loopback: the name, the IPv6 loopback, or an IPv4 in `127/8` — also in the IPv4-mapped
 *  IPv6 forms the URL parser produces (`::ffff:127.0.0.1`, and its compressed `::ffff:7f00:1`). */
export function loopbackHost(host: string): boolean {
	if (LOOPBACK_V4.test(host)) return true;
	const tail = host.slice(host.lastIndexOf(":") + 1);
	if ((host === "::1" || host.startsWith("::ffff:")) && (tail === "" || LOOPBACK_V4.test(tail))) return tail !== "" || host === "::1";
	const hex = host.match(/^(?:::ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
	if (hex === null) return host === "::1" || host === "localhost";
	return Math.floor(Number.parseInt(hex[1], 16) / 256) === 127;
}

/** Whether the admitted request origin may carry this Pi's sign-in: https, or plain http only on loopback. */
function requestOriginOk(request: HttpRequest): boolean {
	try {
		return originAllowed(new URL(request.origin));
	} catch {
		return false;
	}
}

/** The one canonical callback URL: what the authorization request names, what the exchange recomputes, and what the IdP registration holds. */
function callbackUrl(request: HttpRequest): string {
	return `${request.origin}${SIGN_IN_PREFIX}${OIDC_PATH}callback`;
}

/** The provider's discovered metadata and client, cached per issuer, client and redirect while fresh. */
const discovered = new Map<string, { readonly at: number; readonly value: Configuration }>();

async function configured(settings: ShownSettings, redirect: string, secret?: string): Promise<Configuration> {
	const key = `${settings.issuer}|${settings.clientId}|${redirect}|${secret ?? ""}`;
	const held = discovered.get(key);
	if (held !== undefined && epochNow() - held.at < TEN_MINUTES_MS) return held.value;
	const value = await discovery(new URL(settings.issuer), settings.clientId, { redirect_uris: [redirect] }, secret === undefined ? None() : ClientSecretBasic(secret));
	// ID tokens carry the identity: verify their signature, not just their claims.
	enableNonRepudiationChecks(value);
	discovered.set(key, { at: epochNow(), value });
	return value;
}

/** The page a finished sign-in lands on: it keeps its token the way the sign-in plugin's own pages do, then opens Pi. */
function landingPage(request: HttpRequest, token: string): string {
	return pageWith(messages("waiting"), request.nonce, `try{localStorage.setItem(${JSON.stringify(SIGN_IN_STORAGE)}, ${JSON.stringify(token)});}catch(e){}location.replace("/");`);
}

/** A plain notice page: its one line, no script. */
function notice(request: HttpRequest, text: string): HttpResponse {
	return { kind: "html", body: pageWith(text, request.nonce, "") };
}

function pageWith(text: string, nonce: string, script: string): string {
	const escaped = text.replace(/[&<]/g, (each) => (each === "&" ? "&amp;" : "&lt;"));
	return [
		"<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>",
		"<title>Pi</title>",
		`<p>${escaped}</p>`,
		script === "" ? "" : `<script${nonce === "" ? "" : ` nonce="${nonce}"`}>${script}</script>`,
	].join("");
}

/** `constant`, kept for hosts that want a plain settings row as one watchable (the Settings face reads the parts). */
export const emptyShown = constant<ShownSettings>(shownSettings(initialSettings()));
