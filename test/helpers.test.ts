// The claim-handling helpers: scopes, group claims, the allow-lists, display names, attempt keys and patch checks —
// everything the routes decide on before and after `openid-client` finishes its checks.

import assert from "node:assert/strict";
import { it } from "node:test";
import { allowedFor, applyPatch, bindingOk, BIND_COOKIE, browserLabel, claimText, currentSubject, displayName, effectiveSettings, fileLayers, finishLink, groupsFromClaim, initialSettings, mappedSubject, mergeMissingClaims, openCompletedLink, originAllowed, peekCompletedLink, readRows, rosterMembers, scopesWith, shownSettings, takeCompletedLink, type OidcStored } from "../server.ts";

it("puts openid first in every scope list", () => {
	assert.equal(scopesWith("profile"), "openid profile");
	assert.equal(scopesWith("openid profile"), "openid profile");
	assert.equal(scopesWith(""), "openid");
});

it("reads groups from arrays, comma texts and nothing else", () => {
	assert.deepEqual(groupsFromClaim({ groups: ["a", "b"] }, "groups"), ["a", "b"]);
	assert.deepEqual(groupsFromClaim({ groups: "a, b" }, "groups"), ["a", "b"]);
	assert.deepEqual(groupsFromClaim({ groups: 4 }, "groups"), []);
	assert.deepEqual(groupsFromClaim({}, "groups"), []);
});

it("starts closed: empty lists admit nobody until allow-anyone is opted into", () => {
	const closed = { allowedGroups: [], allowedSubjects: [], allowAnyone: false };
	assert.equal(allowedFor(closed, "bob", []), false);
	assert.equal(allowedFor({ ...closed, allowAnyone: true }, "bob", []), true);
});

it("allows a named subject or one of its named groups", () => {
	const settings = { allowedGroups: ["staff"], allowedSubjects: ["alice"], allowAnyone: false };
	assert.equal(allowedFor(settings, "alice", []), true);
	assert.equal(allowedFor(settings, "bob", ["staff", "others"]), true);
	assert.equal(allowedFor(settings, "bob", ["vendors"]), false);
	assert.equal(allowedFor(settings, "bob", []), false);
});

it("names a person by the configured claim, then the usual ones, then the subject", () => {
	const claims = { preferred_username: "bob", email: "bob@example.com" };
	assert.equal(displayName(claims, "nickname", "bob@sub"), "bob");
	assert.equal(displayName({}, "nickname", "bob@sub"), "bob@sub");
	assert.equal(displayName({ nickname: " Bobby " }, "nickname", "x"), "Bobby");
	assert.equal(claimText({ a: 3 }, "a"), undefined);
});

it("labels a sign-in from at most a few words of the User-Agent", () => {
	assert.equal(browserLabel("Mozilla/5.0 (X11) Chrome/140 Safari/537"), "Mozilla/5.0 X11 Chrome/140");
	assert.equal(browserLabel(null), "");
});

it("starts with sane defaults: JIT on, closed lists, sane claim names", () => {
	const stored = initialSettings();
	assert.equal(stored.jitProvisioning, true);
	assert.equal(stored.groupsClaim, "groups");
	assert.deepEqual(stored.allowedGroups, []);
	assert.equal(stored.allowAnyone, false);
	assert.equal(stored.legacyIssuer, "");
	assert.equal(shownSettings(stored).hasSecret, false);
});

it("applies only the named fields, checked", () => {
	const stored = initialSettings();
	applyPatch(stored, { issuer: "https://id.example", clientId: " pi ", scopes: "profile email", allowedGroups: ["a", "a", " b "], jitProvisioning: false, allowAnyone: true, legacyIssuer: "https://old.example", rosterUrl: "http://localhost:9100/roster" });
	assert.equal(stored.issuer, "https://id.example");
	assert.equal(stored.clientId, "pi");
	assert.equal(stored.scopes, "openid profile email");
	assert.deepEqual(stored.allowedGroups, ["a", "b"]);
	assert.equal(stored.jitProvisioning, false);
	assert.equal(stored.allowAnyone, true);
	assert.equal(stored.legacyIssuer, "https://old.example");
	assert.equal(stored.rosterUrl, "http://localhost:9100/roster");
	assert.equal(stored.nameClaim, "name");
});

it("refuses a plain-http issuer, an empty client id and a non-https roster", () => {
	assert.throws(() => applyPatch(initialSettings(), { issuer: "http://id.example" }));
	assert.throws(() => applyPatch(initialSettings(), { issuer: "not a url" }));
	assert.throws(() => applyPatch(initialSettings(), { clientId: "  " }));
	assert.throws(() => applyPatch(initialSettings(), { rosterUrl: "ftp://files.example/roster" }));
	assert.equal(initialSettings().rosterUrl, "");
	applyPatch(initialSettings(), { rosterUrl: "" });
});

it("binds a callback to the browser that started the attempt", () => {
	assert.equal(bindingOk(`${BIND_COOKIE}=abc`, "abc"), true);
	assert.equal(bindingOk(`other=1; ${BIND_COOKIE}=abc; more=2`, "abc"), true);
	assert.equal(bindingOk(`${BIND_COOKIE}=abc`, "other"), false);
	assert.equal(bindingOk(null, "abc"), false);
});

it("maps identities on the issuer and the subject together", () => {
	assert.equal(mappedSubject("https://id.example", "bob"), "https://id.example|bob");
	assert.notEqual(mappedSubject("https://a.example", "bob"), mappedSubject("https://b.example", "bob"));
});

it("reads a roster whole, and refuses a malformed one before anything is written", () => {
	assert.deepEqual(rosterMembers({ members: [{ subject: " bob ", name: " Bob ", groups: ["staff"] }] }), [
		{ subject: "bob", name: "Bob", groups: ["staff"] },
	]);
	assert.deepEqual(rosterMembers({ members: [] }), []);
	assert.throws(() => rosterMembers({}));
	assert.throws(() => rosterMembers(null));
	assert.throws(() => rosterMembers({ members: [{ subject: "bob" }] }));
	assert.throws(() => rosterMembers({ members: ["bob"] }));
});

it("steps a legacy mapping over only while the named legacy issuer is still current", async () => {
	const calls: { subject: string; person?: string }[] = [];
	const revokes: string[] = [];
	const flow = {
		identities: {},
		syncPeople: () => null,
		complete: () => ({ kind: "signed-in" }),
		identify: (args: { subject: string; person: string }) => {
			calls.push(args);
			return null;
		},
		personOf: (args: { subject: string }) => (args.subject.includes("|") ? null : "p-1"),
		revokeIdentity: (args: { subject: string }) => {
			revokes.push(args.subject);
			return null;
		},
	};
	// No legacy issuer named: a bare-subject mapping stays unknown to the new scoped one.
	assert.equal(await currentSubject(flow, "https://id.example", "", "bob"), "https://id.example|bob");
	assert.deepEqual(calls, []);
	// The named legacy issuer is the current one: the old mapping steps over once.
	assert.equal(await currentSubject(flow, "https://id.example", "https://id.example", "bob"), "https://id.example|bob");
	assert.deepEqual(calls, [{ provider: "oidc", subject: "https://id.example|bob", person: "p-1" }]);
	// A different legacy issuer than the current one: no inheritance across issuers.
	calls.length = 0;
	assert.equal(await currentSubject(flow, "https://new.example", "https://old.example", "bob"), "https://new.example|bob");
	assert.deepEqual(calls, []);
});

it("allows only https origins, or plain http on true loopback hosts", () => {
	assert.equal(originAllowed(new URL("https://pi.example")), true);
	assert.equal(originAllowed(new URL("http://localhost:8799")), true);
	assert.equal(originAllowed(new URL("http://[::1]:8799")), true);
	assert.equal(originAllowed(new URL("http://[::ffff:127.0.0.1]:8799")), true);
	assert.equal(originAllowed(new URL("http://127.0.0.1:8799")), true);
	assert.equal(originAllowed(new URL("http://127.0.0.2")), true);
	assert.equal(originAllowed(new URL("http://127.example.com")), false);
	assert.equal(originAllowed(new URL("http://pi.example")), false);
	assert.equal(originAllowed(new URL("ftp://pi.example")), false);
});

it("reads every identity row through one whole list", () => {
	const seen: [string, unknown][] = [];
	const rows = Array.from({ length: 250 }, (_each, at) => ({ provider: "oidc", subject: `s-${at}`, person: `p-${at}` }));
	const self = {
		list: (name: string, joins: readonly [unknown, Record<string, unknown>]) => {
			seen.push([name, joins[0][1]]);
			return { value: { rows } };
		},
	};
	const read = readRows(self);
	assert.equal(read({}, { provider: "oidc" }).value.rows.length, 250);
	assert.equal(seen.length, 1);
});

it("finishes a link on the owning account, and moves an owned identity only with a transfer", async () => {
	const bound: { subject: string; person: string }[] = [];
	const flow = {
		identities: {},
		syncPeople: () => null,
		complete: () => ({ kind: "signed-in" }),
		identify: (args: { subject: string; person: string }) => {
			bound.push(args);
			return null;
		},
		personOf: (args: { subject: string }) => (args.subject.endsWith("|free") ? null : "p-other"),
		revokeIdentity: () => null,
	};
	const me = { kind: "person", person: "p-mine" };
	// A free identity binds at once.
	await finishLink(flow, { subject: "https://id.example|free", person: "p-mine" }, me, undefined);
	assert.deepEqual(bound, [{ provider: "oidc", subject: "https://id.example|free", person: "p-mine" }]);
	// An identity another account owns: refused without a transfer, moved with one.
	await assert.rejects(finishLink(flow, { subject: "https://id.example|bob", person: "p-mine" }, me, undefined));
	assert.equal(bound.length, 1);
	await finishLink(flow, { subject: "https://id.example|bob", person: "p-mine" }, me, true);
	assert.equal(bound.length, 2);
});

it("keeps a link code through a conflict and spends it only on a finished link", async () => {
	const flow = {
		identities: { ofProvider: "ofProvider", ofPerson: "ofPerson" },
		syncPeople: () => null,
		complete: () => ({ kind: "signed-in" }),
		identify: (_args: unknown) => null,
		personOf: () => "p-other",
		revokeIdentity: (_args: unknown) => null,
	};
	const me = { kind: "person", person: "p-dee" };
	const code = openCompletedLink({ subject: "https://id.example|dee", person: "p-dee" });
	assert.deepEqual(peekCompletedLink(code), { subject: "https://id.example|dee", person: "p-dee" });
	// The first finish meets a conflict; the code stands, so the same finish retries with a transfer.
	await assert.rejects(finishLink(flow, peekCompletedLink(code)!, me, undefined));
	assert.deepEqual(peekCompletedLink(code), { subject: "https://id.example|dee", person: "p-dee" });
	await finishLink(flow, peekCompletedLink(code)!, me, true);
	// Only a finished link spends the code; after that it is gone.
	assert.equal(takeCompletedLink(code)?.person, "p-dee");
	assert.equal(peekCompletedLink(code), undefined);
});

it("merges settings over the config file over the defaults, and carries the file secrets", () => {
	const file = { issuer: "https://zitadel.example", clientId: "4055", scopes: "openid profile", allowedGroups: ["admin", "user"], allowAnyone: false, secret: " s3cret " };
	// Nothing saved in Settings yet: the file decides, defaults fill the rest.
	const fromFile = effectiveSettings(initialSettings(), file);
	assert.equal(fromFile.issuer, "https://zitadel.example");
	assert.equal(fromFile.allowedGroups.join(","), "admin,user");
	assert.equal(fromFile.scopes, "openid profile");
	assert.equal(fromFile.nameClaim, "name");
	assert.equal(fromFile.fileSecret, "s3cret");
	// A field Settings saved itself wins over the file; its untouched defaults let the file decide.
	const saved: OidcStored = { ...initialSettings(), issuer: "https://saved.example", jitProvisioning: false, secretToken: "t", secretFor: "th" };
	const merged = effectiveSettings(saved, file);
	assert.equal(merged.issuer, "https://saved.example");
	assert.equal(merged.clientId, "4055");
	assert.equal(merged.jitProvisioning, false);
	assert.equal(merged.secretToken, "t");
	assert.equal(merged.fileSecret, "s3cret");
	// No file at all: exactly the defaults, no file secrets.
	const bare = effectiveSettings(initialSettings(), undefined);
	assert.equal(bare.issuer, "");
	assert.equal(bare.fileSecret, undefined);
});

it("overlays the device-policy layer on the Pi's own file", () => {
	const merged = fileLayers({
		layers: { admin: { kind: "read", value: { allowAnyone: true } }, pi: { kind: "read", value: { issuer: "https://pi.example", allowAnyone: false } } },
	});
	assert.equal(merged.issuer, "https://pi.example");
	assert.equal(merged.allowAnyone, true);
	const held = fileLayers({ layers: { admin: { kind: "unreadable" }, pi: { kind: "absent" } } });
	assert.deepEqual(held, {});
});

it("fills only what the ID token left out from the userinfo answer", () => {
	const claims: Record<string, unknown> = { sub: "359845685531049987", iss: "https://zitadel.example", name: "" };
	mergeMissingClaims(claims, { sub: "other", name: "Ada", nickname: "ada", given_name: "Ada", groups: ["staff"] });
	assert.equal(claims.sub, "359845685531049987");
	assert.equal(claims.name, "Ada");
	assert.equal(claims.nickname, "ada");
	assert.deepEqual(claims.groups, ["staff"]);
	// Present claims are never overwritten.
	mergeMissingClaims(claims, { name: "Someone else", iss: "https://elsewhere" });
	assert.equal(claims.name, "Ada");
	assert.equal(claims.iss, "https://zitadel.example");
});
