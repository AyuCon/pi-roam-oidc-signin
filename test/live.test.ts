// The plugin against a real Pi Roam server (`testServer`): the real `pi.sign-in` serves identities, so reconciliation
// runs over the same calls the Settings action and the `oidc-reconcile` command make. The roster endpoint is stubbed
// in-process; the settings row is what `initialSettings` plus a patch gives. This tier proves the wiring: registries
// declared, routes registered, methods resolving against the installed sign-in plugin, issued tokens living and dying
// with the identities a reconcile keeps and drops.

import assert from "node:assert/strict";
import { it } from "node:test";
import { BACKGROUND_CONTEXT as context } from "@earendil-works/pi-roam/v1";
import { testServer } from "@earendil-works/pi-roam/v1/testing";
import { SignInFlow, SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import { finishLink, initialSettings, reconcileNow, type FlowLike, type IdentityRow } from "../server.ts";

const ISS = "https://id.example";

it("reconciles against the real pi.sign-in flow and its routes answer", async () => {
	const srv = await testServer({ plugins: ["."] }, context);
	try {
		// The provider registered its routes under the sign-in prefix on a host where the registries are declared.
		const answered = await fetch(`http://127.0.0.1:${srv.port}/_pi-roam/sign-in/oidc/`);
		assert.equal(answered.status, 200);
		assert.match(await answered.text(), /OIDC sign-in is not configured yet/);
		assert.deepEqual(srv.errors.filter((each) => each.kind !== "apply_waiting"), []);
		const flow = (await srv.host.get(SignInFlow, {}, context)) as unknown as FlowLike;
		const signIns = await srv.host.get(SignIns, {}, context);
		const previous = globalThis.fetch;
		globalThis.fetch = async () =>
			new Response(
				JSON.stringify({ members: [{ subject: "bob", name: "Bob", groups: ["staff"] }, { subject: "carl", name: "Carl", groups: ["staff"] }] }),
				{ status: 200 },
			);
		try {
			const bob = await flow.complete({ provider: "oidc", subject: `${ISS}|bob`, name: "Bob", makes: "person", groups: ["staff"], label: "t", kind: "browser" }, context);
			const gone = await flow.complete({ provider: "oidc", subject: `${ISS}|gone`, name: "Gone", makes: "person", label: "t", kind: "browser" }, context);
			const carl = await flow.complete({ provider: "oidc", subject: "carl", name: "Carl", makes: "person", groups: ["staff"], label: "t", kind: "browser" }, context);
			assert.equal(bob.kind, "signed-in");
			assert.equal(gone.kind, "signed-in");
			assert.equal(carl.kind, "signed-in");
			// JIT off: an unknown subject is refused, not provisioned.
			const off = await flow.complete({ provider: "oidc", subject: `${ISS}|nils`, name: "Nils", makes: "none", label: "t", kind: "browser" }, context);
			assert.deepEqual(off, { kind: "refused", reason: "unknown" });
			const rows: IdentityRow[] = [
				{ provider: "oidc", subject: `${ISS}|bob`, person: bob.person ?? "" },
				{ provider: "oidc", subject: `${ISS}|gone`, person: gone.person ?? "" },
				{ provider: "oidc", subject: "carl", person: carl.person ?? "" },
			];
			const readRowsTest = () => ({ value: { rows } });
			// Both issued tokens answer before the reconcile.
			assert.equal((await signIns.verify(gone.issued?.token ?? "", context))?.kind, "person");
			// Named legacy issuer: the bare `carl` mapping steps over; only `gone` loses its sign-ins, and its
			// previously issued token stops answering at once.
			const named = await reconcileNow(
				{ ...initialSettings(), issuer: ISS, rosterUrl: "https://id.example/roster", allowedGroups: ["staff"], legacyIssuer: ISS },
				flow,
				readRowsTest,
				context,
			);
			assert.deepEqual(named, { persons: 2, revoked: 2 });
			assert.equal(await flow.personOf({ provider: "oidc", subject: `${ISS}|carl` }, context), carl.person);
			assert.equal((await signIns.verify(bob.issued?.token ?? "", context))?.kind, "person");
			assert.equal(await signIns.verify(gone.issued?.token ?? "", context), null);
			// Another issuer named as legacy: no carry-over; the bare mapping is revoked with the unlisted one.
			const other = await reconcileNow(
				{ ...initialSettings(), issuer: ISS, rosterUrl: "https://id.example/roster", allowedGroups: ["staff"], legacyIssuer: "https://old.example" },
				flow,
				readRowsTest,
				context,
			);
			assert.deepEqual(other, { persons: 2, revoked: 2 });
			// An identity owned by another account moves only with an explicit transfer; without one the old binding stands.
			await assert.rejects(finishLink(flow, { subject: `${ISS}|carl`, person: bob.person ?? "" }, { kind: "person", person: bob.person ?? "" }, undefined, context));
			assert.equal(await flow.personOf({ provider: "oidc", subject: `${ISS}|carl` }, context), carl.person);
			await finishLink(flow, { subject: `${ISS}|carl`, person: bob.person ?? "" }, { kind: "person", person: bob.person ?? "" }, true, context);
			assert.equal(await flow.personOf({ provider: "oidc", subject: `${ISS}|carl` }, context), bob.person);
			// A later reconcile with migration on must not undo that transfer: the scoped binding stands.
			const after = await reconcileNow(
				{ ...initialSettings(), issuer: ISS, rosterUrl: "https://id.example/roster", allowedGroups: ["staff"], legacyIssuer: ISS },
				flow,
				readRowsTest,
				context,
			);
			assert.equal(after.persons, 2);
			assert.equal(await flow.personOf({ provider: "oidc", subject: `${ISS}|carl` }, context), bob.person);
			// The same roster once more: listed members still sign in, and the transferred binding still stands.
			const twice = await reconcileNow(
				{ ...initialSettings(), issuer: ISS, rosterUrl: "https://id.example/roster", allowedGroups: ["staff"], legacyIssuer: ISS },
				flow,
				readRowsTest,
				context,
			);
			assert.equal(twice.persons, 2);
			const again = await flow.complete({ provider: "oidc", subject: `${ISS}|bob`, name: "Bob", makes: "person", groups: ["staff"], label: "t", kind: "browser" }, context);
			assert.equal(again.kind, "signed-in");
			assert.equal(await flow.personOf({ provider: "oidc", subject: `${ISS}|carl` }, context), bob.person);
		} finally {
			globalThis.fetch = previous;
		}
	} finally {
		await srv.close(context);
	}
});
