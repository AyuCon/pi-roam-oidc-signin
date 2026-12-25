// The settings kind: its one thing is seeded at Pi, Admin's `configure` checks and stores what it is given, and
// Viewer sees the shown fields without the vault's bytes. The sign-in routes themselves talk to `SignInFlow` and are
// covered end to end by a running Pi; here: what the Settings face reads and writes.

import assert from "node:assert/strict";
import { afterEach, beforeEach, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context } from "@earendil-works/pi-roam/v1";
import { type KindServer, kindServer } from "@earendil-works/pi-roam/v1/testing";
import { OidcSettingsKind } from "../contract.ts";
import { oidcSignInPlugin } from "../plugin.ts";
import oidcServer, { initialSettings, reconcileNow } from "../server.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

let k: KindServer<typeof OidcSettingsKind>;
beforeEach(async () => {
	k = await kindServer({ name: oidcSignInPlugin.name, root: ROOT, server: oidcServer }, OidcSettingsKind, context);
});
afterEach(() => k.close());

it("shows sane defaults before anyone configures it", async () => {
	const ann = await k.person("Ann");
	const settings = await k.thingIn(k.pi);
	await k.role(k.pi, settings, { kind: "person", person: ann.person }, "viewer");
	await k.holding(ann, k.pi, settings, async (ref) => {
		assert.equal(ref.jitProvisioning!.value, true);
		assert.equal(ref.groupsClaim!.value, "groups");
		assert.equal(ref.allowAnyone!.value, false);
		assert.equal(ref.hasSecret!.value, false);
		assert.deepEqual(ref.allowedGroups!.value, []);
	});
});

it("stores what Admin configures, checked, and shows it back", async () => {
	const ada = await k.person("Ada");
	const settings = await k.thingIn(k.pi);
	await k.role(k.pi, settings, { kind: "person", person: ada.person }, "admin");
	await k.holding(ada, k.pi, settings, async (ref, ctx) => {
		await ref.configure!(
			{ issuer: "https://id.example", clientId: "pi", scopes: "profile", allowedGroups: ["staff", "staff", " ops "], allowAnyone: true },
			ctx,
		);
		assert.equal(ref.issuer!.value, "https://id.example");
		assert.equal(ref.clientId!.value, "pi");
		assert.equal(ref.scopes!.value, "openid profile");
		assert.deepEqual(ref.allowedGroups!.value, ["staff", "ops"]);
		assert.equal(ref.allowAnyone!.value, true);
	});
});

it("refuses a plain-http issuer and an empty client id", async () => {
	const ada = await k.person("Ada");
	const settings = await k.thingIn(k.pi);
	await k.role(k.pi, settings, { kind: "person", person: ada.person }, "admin");
	await k.holding(ada, k.pi, settings, async (ref, ctx) => {
		await assert.rejects(ref.configure!({ issuer: "http://id.example" }, ctx));
		await assert.rejects(ref.configure!({ clientId: "  " }, ctx));
		await assert.rejects(ref.configure!({ rosterUrl: "ftp://files.example/roster" }, ctx));
		assert.equal(ref.issuer!.value, "");
	});
});

it("starts a linking attempt only at an http(s) origin", async () => {
	const bo = await k.person("Bo");
	const settings = await k.thingIn(k.pi);
	await k.role(k.pi, settings, { kind: "person", person: bo.person }, "viewer");
	await k.holding(bo, k.pi, settings, async (ref, ctx) => {
		const started = await ref.linkStart!({ origin: "https://pi.example" }, ctx);
		assert.match(started.url, /^https:\/\/pi\.example\/_pi-roam\/sign-in\/oidc\/\?pi=.+/);
		await assert.rejects(ref.linkStart!({ origin: "javascript:alert(1)" }, ctx));
		await assert.rejects(ref.linkStart!({ origin: "http://127.example.com" }, ctx));
	});
});

it("reconciles the roster through the same policy, migrates empty scoped keys and keeps existing bindings", async () => {
	const previous = globalThis.fetch;
	globalThis.fetch = async () =>
		new Response(JSON.stringify({ members: [{ subject: "bob", name: "Bob", groups: ["staff"] }, { subject: "carl", name: "Carl", groups: ["staff"] }, { subject: "nils", name: "Nils" }] }), { status: 200 });
	const mkFlow = (owners: Record<string, string>) => {
		const calls = { identified: [] as { subject: string; person: string }[], revoked: [] as string[], sent: undefined as { members: { subject: string; name: string }[] } | undefined };
		const flow = {
			identities: { ofProvider: "ofProvider", ofPerson: "ofPerson" },
			syncPeople: (args: { members: { subject: string; name: string }[] }) => {
				calls.sent = args;
				return null;
			},
			complete: () => ({ kind: "signed-in" }),
			identify: (args: { subject: string; person: string }) => {
				calls.identified.push(args);
				return null;
			},
			personOf: (args: { subject: string }) => owners[args.subject] ?? null,
			revokeIdentity: (args: { subject: string }) => {
				calls.revoked.push(args.subject);
				return null;
			},
		};
		return { flow, calls };
	};
	const rowsWithCarl = (carlPerson: string) => () => ({
		value: {
			rows: [
				{ provider: "oidc", subject: "https://id.example|bob", person: "p-bob" },
				{ provider: "oidc", subject: "https://id.example|gone", person: "p-gone" },
				{ provider: "oidc", subject: "https://id.example|carl", person: carlPerson },
				{ provider: "oidc", subject: "carl", person: "p-carl" },
			],
		},
	});
	const stored = { ...initialSettings(), issuer: "https://id.example", rosterUrl: "https://id.example/roster", allowedGroups: ["staff"] };
	// Without a named legacy issuer: both carl keys end their sign-ins, nothing moves.
	const closed = mkFlow({});
	const first = await reconcileNow(stored, closed.flow, rowsWithCarl("p-scope"));
	assert.deepEqual(closed.calls.sent?.members, [{ subject: "https://id.example|bob", name: "Bob" }, { subject: "https://id.example|carl", name: "Carl" }]);
	assert.deepEqual(closed.calls.revoked, ["https://id.example|gone", "carl"]);
	assert.deepEqual(closed.calls.identified, []);
	assert.deepEqual(first, { persons: 2, revoked: 2 });
	// Legacy issuer named and the scoped key still empty: the legacy mapping steps over once.
	const empty = mkFlow({});
	const second = await reconcileNow({ ...stored, legacyIssuer: "https://id.example" }, empty.flow, rowsWithCarl("p-scope"));
	assert.deepEqual(empty.calls.identified, [{ provider: "oidc", subject: "https://id.example|carl", person: "p-carl" }]);
	assert.deepEqual(second, { persons: 2, revoked: 2 });
	// Legacy issuer named but the scoped key already owned (an explicit transfer): the binding stands, only the legacy key is retired.
	const owned = mkFlow({ "https://id.example|carl": "p-scope" });
	const third = await reconcileNow({ ...stored, legacyIssuer: "https://id.example" }, owned.flow, rowsWithCarl("p-scope"));
	assert.deepEqual(owned.calls.identified, []);
	assert.deepEqual(owned.calls.sent?.members, [
		{ subject: "https://id.example|bob", name: "Bob" },
		{ subject: "https://id.example|carl", name: "Carl" },
	]);
	assert.deepEqual(owned.calls.revoked, ["https://id.example|gone", "carl"]);
	assert.deepEqual(third, { persons: 2, revoked: 2 });
	globalThis.fetch = previous;
});
