// The OIDC sign-in plugin on the page: its kind's title, and its Settings part — the issuer fields, the two vault
// secrets as masked fields, the allow-lists, the JIT switch, and the account-linking row. Saving writes through Edit
// (secret bytes go to the vault there); Reconcile runs the roster sync now; Link opens the provider's one-time link
// for the signed-in person, which links their OIDC identity to their account on the way back.

import { defineFacet, Translations } from "@earendil-works/pi-roam/v1";
import { ErrorLine, thingPage, type ThingSettingsProps, useAction, useMessages } from "@earendil-works/pi-roam/v1/web";
import { Button, Field, Form, Input, Stack } from "@earendil-works/elanor-react";
import { useEffect, useState } from "react";
import { OidcSettingsKind } from "./contract.ts";
import { messages } from "./messages.ts";

/** What the part reads: its registration's `read`. */
export const SETTINGS_READ = [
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
] as const;

export default defineFacet((_host, self) => {
	thingPage(self, OidcSettingsKind, {
		title: messages.message("kindTitle"),
		views: [],
		configuration: true,
		settings: { component: OidcSettings, read: SETTINGS_READ },
	});
	self.contribute(Translations, messages.translations);
});

/** The OIDC sign-in Settings part: its fields, Save and Reconcile, and the linking row below them. */
export function OidcSettings({ held, readOnly }: ThingSettingsProps<typeof OidcSettingsKind, typeof SETTINGS_READ>) {
	const data = held.data;
	const edit = readOnly ? undefined : held.can.edit;
	const action = useAction(held);
	const { t } = useMessages(messages);
	const [draft, setDraft] = useState(() => ({
		issuer: data.issuer.value ?? "",
		clientId: data.clientId.value ?? "",
		scopes: data.scopes.value ?? "",
		nameClaim: data.nameClaim.value ?? "",
		groupsClaim: data.groupsClaim.value ?? "",
		allowedGroups: (data.allowedGroups.value ?? []).join(", "),
		allowedSubjects: (data.allowedSubjects.value ?? []).join(", "),
		legacyIssuer: data.legacyIssuer.value ?? "",
		rosterUrl: data.rosterUrl.value ?? "",
	}));
	const [jit, setJit] = useState(data.jitProvisioning.value ?? true);
	const [allowAnyone, setAllowAnyone] = useState(data.allowAnyone.value ?? false);
	const [pendingCode, setPendingCode] = useState("");
	const [problem, setProblem] = useState<string>();
	const [subjects, setSubjects] = useState<readonly string[]>([]);
	useEffect(() => {
		let live = true;
		void action
			.run(async (ctx) => await held.can.read.linked({}, ctx))
			.then((answer) => {
				if (answer.kind === "done" && live) setSubjects(answer.value.subjects);
			})
			.catch(() => undefined);
		return () => {
			live = false;
		};
	}, [action, held]);
	const save = async () => {
		if (edit === undefined || action.pending) return;
		setProblem(undefined);
		const result = await action.run((ctx) =>
			edit.configure(
				{
					issuer: draft.issuer,
					clientId: draft.clientId,
					scopes: draft.scopes,
					nameClaim: draft.nameClaim,
					groupsClaim: draft.groupsClaim,
					allowedGroups: splitList(draft.allowedGroups),
					allowedSubjects: splitList(draft.allowedSubjects),
					jitProvisioning: jit,
					allowAnyone,
					legacyIssuer: draft.legacyIssuer,
					rosterUrl: draft.rosterUrl,
					secret: fieldText("oidc-secret"),
					rosterSecret: fieldText("oidc-roster-secret"),
				},
				ctx,
			),
		);
		if (result.kind === "done") setSubjects(result.value.subjects);
		else setProblem("message" in result ? String(result.message) : String(result.kind));
	};
	const reconcile = () => {
		if (edit === undefined || action.pending) return;
		void action
			.run((ctx) => edit.reconcile({}, ctx))
			.catch(() => undefined);
	};
	const link = () => {
		if (action.pending) return;
		void (async () => {
			// A code left by a finished callback, or refused once and reconfirmed by pressing again, finishes with a transfer.
			let code = pendingCode;
			const transfer = pendingCode !== "";
			if (code === "") {
				const started = await action.run(async (ctx) => await held.can.read.linkStart({ origin: window.location.origin }, ctx));
				if (started.kind !== "done") {
					setProblem("message" in started ? String(started.message) : String(started.kind));
					return;
				}
				window.open(started.value.url, "_blank", "noopener");
				for (let tries = 0; tries < 120 && code === ""; tries += 1) {
					await new Promise((done) => setTimeout(done, 500));
					code = localStorage.getItem("pi_oidc_link") ?? "";
				}
				if (code === "") return;
			}
			localStorage.removeItem("pi_oidc_link");
			setPendingCode("");
			const finished = await action.run((ctx) => held.can.read.linkFinish({ code, transfer }, ctx));
			if (finished.kind === "done") setSubjects(finished.value.subjects);
			else {
				setProblem("message" in finished ? String(finished.message) : String(finished.kind));
				setPendingCode(code);
			}
		})();
	};
	const text = (key: string, label: string, value: string) => (
		<Field key={key} label={label} htmlFor={`oidc-${key}`}>
			<Input
				id={`oidc-${key}`}
				value={value}
				onChange={(event) => setDraft((each) => ({ ...each, [key]: event.target.value }))}
			/>
		</Field>
	);
	return (
		<Stack align="stretch" gap="small" data-oidc-sign-in="">
			<Form onSubmit={save}>
				{text("issuer", t("issuer"), draft.issuer)}
				{text("clientId", t("clientId"), draft.clientId)}
				<Field label={t("clientSecret")} htmlFor="oidc-secret">
					<Input id="oidc-secret" type="password" placeholder={data.hasSecret.value ? "•••" : ""} />
				</Field>
				{text("scopes", t("scopes"), draft.scopes)}
				{text("nameClaim", t("nameClaim"), draft.nameClaim)}
				{text("groupsClaim", t("groupsClaim"), draft.groupsClaim)}
				{text("allowedGroups", t("allowedGroups"), draft.allowedGroups)}
				{text("allowedSubjects", t("allowedSubjects"), draft.allowedSubjects)}
				<Field label={t("allowAnyone")}>
					<Stack direction="row" gap="xxSmall">
						<Button tone={allowAnyone ? "primary" : "none"} onClick={() => setAllowAnyone(true)}>
							{t("allowOn")}
						</Button>
						<Button tone={allowAnyone ? "none" : "primary"} onClick={() => setAllowAnyone(false)}>
							{t("allowOff")}
						</Button>
					</Stack>
				</Field>
				{text("legacyIssuer", t("legacyIssuer"), draft.legacyIssuer)}
				{text("rosterUrl", t("rosterUrl"), draft.rosterUrl)}
				<Field label={t("rosterSecret")} htmlFor="oidc-roster-secret">
					<Input id="oidc-roster-secret" type="password" placeholder={data.hasSecret.value ? "•••" : ""} />
				</Field>
				<Stack direction="row" gap="xxSmall">
					<Button tone={jit ? "primary" : "none"} onClick={() => setJit(true)}>
						{t("jit")}
					</Button>
					<Button tone={jit ? "none" : "primary"} onClick={() => setJit(false)}>
						{t("jit")}
					</Button>
				</Stack>
				{problem === undefined ? null : <ErrorLine>{problem}</ErrorLine>}
				{edit === undefined ? null : (
					<Stack direction="row" gap="xxSmall">
						<Button type="submit">{t("save")}</Button>
						<Button onClick={reconcile}>{t("reconcile")}</Button>
					</Stack>
				)}
			</Form>
			<Stack align="stretch" gap="xxSmall">
				<strong>{t("linkTitle")}</strong>
				{subjects.length === 0 ? (
					<span>{t("linkNone")}</span>
				) : (
					subjects.map((each) => <span key={each}>{t("linkOne", each)}</span>)
				)}
				<Button onClick={link}>{t("linkAct")}</Button>
			</Stack>
		</Stack>
	);
}

/** Splits a comma-separated field into a list. */
function splitList(typed: string): string[] {
	return typed
		.split(",")
		.map((each) => each.trim())
		.filter((each) => each !== "");
}

/** The typed text of one masked field, read by its id; an empty field keeps the stored value. */
function fieldText(id: string): string | undefined {
	const node = document.getElementById(id);
	return node instanceof HTMLInputElement && node.value !== "" ? node.value : undefined;
}
