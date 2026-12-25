// The OIDC checks `openid-client` runs on this plugin's behalf, pinned down against a stub issuer: a well-formed
// signed ID token completes; a wrong issuer, audience, nonce, state, an expired token and a broken signature all
// refuse. This is what keeps identity on the immutable `iss` + `sub` pair and nothing else.

import assert from "node:assert/strict";
import { it } from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { authorizationCodeGrant, ClientSecretBasic, Configuration, customFetch, enableNonRepudiationChecks, type ServerMetadata } from "openid-client";

const ISSUER = "https://id.example";
const CLIENT = "pi-client";
const REDIRECT = "http://localhost:3849/_pi-roam/sign-in/oidc/callback";

const { privateKey, publicKey } = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(publicKey)), alg: "RS256", use: "sig" };

/** Signs an ID token with the stub issuer's key; `extra` overrides text claims, `times` the numeric ones. */
async function idToken(extra: Record<string, unknown> = {}, times: { readonly iat?: number; readonly exp?: number } = {}): Promise<string> {
	const now = Math.floor(Date.now() / 1000);
	const jwt = new SignJWT({ iss: ISSUER, aud: CLIENT, sub: "bob", auth_time: now, nonce: "nonce-1", ...extra });
	jwt.setProtectedHeader({ alg: "RS256" });
	jwt.setIssuedAt(new Date((times.iat ?? now) * 1000));
	jwt.setExpirationTime(new Date((times.exp ?? now + 60) * 1000));
	return await jwt.sign(privateKey);
}

/** Answers the issuer's two endpoints and nothing else; counts the calls. */
function stubFetch(idTokenValue: string): { fetch: (input: unknown, init?: unknown) => Promise<Response>; calls: number } {
	const state = { calls: 0 };
	state.fetch = async (input: unknown): Promise<Response> => {
		state.calls += 1;
		const url = String(input);
		if (url.endsWith("/jwks")) return Response.json({ keys: [jwk] });
		if (url.endsWith("/token")) return Response.json({ access_token: "at", id_token: idTokenValue, token_type: "Bearer", expires_in: 60 });
		return new Response("no such endpoint", { status: 404 });
	};
	return state;
}

/** Runs one callback through the grant with the checks this plugin passes. */
async function finish(idTokenValue: string, state: string, nonce: string): Promise<Record<string, unknown> | undefined> {
	const stub = stubFetch(idTokenValue);
	const metadata = {
		issuer: ISSUER,
		authorization_endpoint: `${ISSUER}/auth`,
		token_endpoint: `${ISSUER}/token`,
		jwks_uri: `${ISSUER}/jwks`,
	} as ServerMetadata;
	const config = new Configuration(metadata, CLIENT, { client_secret: "s", redirect_uris: [REDIRECT] }, ClientSecretBasic("s"));
	enableNonRepudiationChecks(config);
	config[customFetch] = stub.fetch as never;
	const current = new URL(`${REDIRECT}?code=abc&state=${state}`);
	const tokens = await authorizationCodeGrant(
		config,
		current,
		{ expectedState: "state-1", expectedNonce: nonce, pkceCodeVerifier: "verifier-value", idTokenExpected: true },
	);
	return tokens.claims() as Record<string, unknown> | undefined;
}

it("completes a well-formed signed sign-in on the immutable iss + sub", async () => {
	const claims = await finish(await idToken(), "state-1", "nonce-1");
	assert.equal(claims?.sub, "bob");
});

it("refuses a wrong issuer, audience, nonce or state", async () => {
	await assert.rejects(finish(await idToken({ iss: "https://evil.example" }), "state-1", "nonce-1"));
	await assert.rejects(finish(await idToken({ aud: "someone-else" }), "state-1", "nonce-1"));
	await assert.rejects(finish(await idToken({ nonce: "other-nonce" }), "state-1", "nonce-1"));
	await assert.rejects(finish(await idToken(), "state-STOLEN", "nonce-1"));
});

it("refuses an expired token and a signature that does not verify", async () => {
	const past = Math.floor(Date.now() / 1000) - 60;
	await assert.rejects(finish(await idToken({}, { exp: past }), "state-1", "nonce-1"));
	const signed = await idToken();
	const [head, body, sig] = signed.split(".");
	await assert.rejects(finish(`${head}.${body}.AAAA${sig}`, "state-1", "nonce-1"));
});
