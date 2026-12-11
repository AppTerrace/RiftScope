/* A project's authorization record, as the pages read it: what the signed
   document permits, what the project's switches may therefore be, and what
   an amendment sends. Pure functions (the server's rules are in
   api/app/authorization.py; these say the same in the page's words). */
import type { Authorization, Project } from "@/lib/types";

/** A technique the Rules of Engagement may permit, and the project's switch
 *  that turns it on. The names are the record's. */
export const TECHNIQUES = [
  { name: "private_addresses", field: "allow_private_ips", label: "Private and internal addresses" },
  { name: "port_scan", field: "allow_port_scan", label: "Port scans" },
  { name: "destructive", field: "allow_destructive", label: "Destructive testing" },
  { name: "proof", field: "allow_proof", label: "Proof of impact" },
  { name: "filters", field: "filters_in_scope", label: "Filters in front of the application" },
  { name: "model_requests", field: "allow_model_requests", label: "Requests written by a model" },
  { name: "design_to_model", field: "allow_design_to_model", label: "Design documents read by a model outside" },
  { name: "metadata_address", field: "allow_metadata_ip", label: "A cloud metadata address" },
] as const;

export type Technique = (typeof TECHNIQUES)[number]["name"];
export type TechniqueField = (typeof TECHNIQUES)[number]["field"];

export function techniqueOf(field: TechniqueField): Technique {
  return TECHNIQUES.find((t) => t.field === field)!.name;
}

export function techniqueLabel(name: string): string {
  return TECHNIQUES.find((t) => t.name === name)?.label ?? name;
}

/** Whether the project's switch for `field` may be turned on as things
 *  stand. A draft has no record yet (activation makes it from the switches),
 *  and neither has the sample project: there the switch is free. */
export function permits(e: Pick<Project, "authorization">, field: TechniqueField): boolean {
  const record = e.authorization;
  return !record || !!record.techniques[techniqueOf(field)];
}

/** The techniques a record permits, as labels, in the order Settings lists them. */
export function permitted(record: Pick<Authorization, "techniques">): string[] {
  return TECHNIQUES.filter((t) => record.techniques[t.name]).map((t) => t.label);
}

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"] as const;
export const WEEKDAYS = DAYS.map((label, i) => ({ value: i + 1, label }));

/** "22:00 to 05:00 on Mon, Tue" — or "Any hour" where the record names none. */
export function hoursText(daily: Authorization["daily_hours"]): string {
  if (!daily) return "Any hour";
  const days = daily.days.length === 0 || daily.days.length === 7 ? "" : ` on ${daily.days.map((d) => DAYS[d - 1]).join(", ")}`;
  return `${daily.from} to ${daily.to}${days}`;
}

/** The lines of a text area as a list of hosts: one a line (or separated by
 *  commas), blanks dropped, repeats kept once. The server checks each. */
export function hostLines(text: string): string[] {
  const seen = new Set<string>();
  for (const part of text.split(/[\n,]+/)) {
    const host = part.trim().toLowerCase();
    if (host) seen.add(host);
  }
  return [...seen];
}

const CLOCK = /^([01]\d|2[0-3]):[0-5]\d$/;

/** The hours of the day as a form holds them; both empty means any hour. */
export type HoursForm = { from: string; to: string; days: number[] };

export function hoursProblem(h: HoursForm): string | null {
  const from = h.from.trim();
  const to = h.to.trim();
  if (!from && !to) return null;
  if (!CLOCK.test(from) || !CLOCK.test(to)) return "24-hour times, like 22:00 and 05:00";
  return from === to ? "Must start and end at different times" : null;
}

/** The most requests a second the document allows, as typed: whole, 1 to
 *  1,000. Empty is no ceiling. */
export function rateProblem(text: string): string | null {
  const t = text.trim();
  if (!t) return null;
  return /^\d{1,4}$/.test(t) && Number(t) >= 1 && Number(t) <= 1000 ? null : "A whole number, 1 to 1,000";
}

/** A target of the project the record in force does not let be tested: it
 *  was added after the record was made, or its address was changed since. */
export function outsideRecord<T extends { id: string; hostname: string; base_url: string; status?: string }>(
  record: Pick<Authorization, "scope"> | null | undefined,
  targets: readonly T[],
): T[] {
  if (!record) return [];
  const listed = new Map(record.scope.map((s) => [s.target_id, s]));
  return targets.filter((t) => {
    if (t.status === "retired") return false;
    const s = listed.get(t.id);
    return !s || s.hostname !== (t.hostname ?? "") || s.base_url !== (t.base_url ?? "");
  });
}

/** What an amendment's form holds beside its document. */
export interface AmendForm {
  note: string;
  techniques: Record<string, boolean>;
  outOfScope: string;
  /** Hosts a login may sign in at beside its target: one a line. */
  signInHosts: string;
  hours: HoursForm;
  approverName: string;
  approverTitle: string;
  approverOrganization: string;
  approverContact: string;
  signedOn: string;
  /** Requests a second, as typed; "" for no ceiling. */
  rateCeiling: string;
  emergencyContact: string;
  dataHandling: string;
  /** The window's two moments (ISO), or null where the form's are unfinished. */
  windowStart: string | null;
  windowEnd: string | null;
}

export function amendFormOf(record: Authorization): AmendForm {
  return {
    note: "",
    techniques: Object.fromEntries(TECHNIQUES.map((t) => [t.name, !!record.techniques[t.name]])),
    outOfScope: record.out_of_scope.join("\n"),
    signInHosts: record.sign_in_hosts.join("\n"),
    hours: record.daily_hours
      ? { from: record.daily_hours.from, to: record.daily_hours.to, days: record.daily_hours.days }
      : { from: "", to: "", days: [] },
    approverName: record.approver_name,
    approverTitle: record.approver_title,
    approverOrganization: record.approver_organization,
    approverContact: record.approver_contact,
    signedOn: record.signed_on ?? "",
    rateCeiling: record.rate_ceiling === null ? "" : String(record.rate_ceiling),
    emergencyContact: record.emergency_contact,
    dataHandling: record.data_handling,
    windowStart: record.window_start,
    windowEnd: record.window_end,
  };
}

const sameList = (a: readonly (string | number)[], b: readonly (string | number)[]) =>
  a.length === b.length && a.every((x, i) => x === b[i]);

/** What the server is sent for an amendment: the note, and only the terms
 *  the form changed (what is not named stays as the version in force has it). */
export function amendTerms(record: Authorization, form: AmendForm): Record<string, unknown> {
  const out: Record<string, unknown> = { note: form.note.trim() };
  const techniques: Record<string, boolean> = {};
  for (const t of TECHNIQUES) {
    if (!!form.techniques[t.name] !== !!record.techniques[t.name]) techniques[t.name] = !!form.techniques[t.name];
  }
  if (Object.keys(techniques).length > 0) out.techniques = techniques;
  const hosts = hostLines(form.outOfScope);
  if (!sameList(hosts, record.out_of_scope)) out.out_of_scope = hosts;
  const signIn = hostLines(form.signInHosts);
  if (!sameList([...signIn].sort(), [...record.sign_in_hosts].sort())) out.sign_in_hosts = signIn;
  const from = form.hours.from.trim();
  const to = form.hours.to.trim();
  const was = record.daily_hours;
  if (!from && !to) {
    if (was) out.clear_daily_hours = true;
  } else {
    const days = [...form.hours.days].sort((a, b) => a - b);
    const all = days.length === 0 ? [1, 2, 3, 4, 5, 6, 7] : days;
    if (!was || was.from !== from || was.to !== to || !sameList(all, was.days)) {
      out.daily_hours = { from, to, days };
    }
  }
  const text: [keyof AmendForm, keyof Authorization, string][] = [
    ["approverName", "approver_name", "approver_name"],
    ["approverTitle", "approver_title", "approver_title"],
    ["approverOrganization", "approver_organization", "approver_organization"],
    ["approverContact", "approver_contact", "approver_contact"],
    ["emergencyContact", "emergency_contact", "emergency_contact"],
    ["dataHandling", "data_handling", "data_handling"],
  ];
  for (const [field, had, name] of text) {
    const now = (form[field] as string).trim();
    if (now !== record[had]) out[name] = now;
  }
  if (form.signedOn && form.signedOn !== (record.signed_on ?? "")) out.signed_on = form.signedOn;
  const rate = form.rateCeiling.trim();
  if (!rate) {
    if (record.rate_ceiling !== null) out.clear_rate_ceiling = true;
  } else if (!rateProblem(rate) && Number(rate) !== record.rate_ceiling) {
    out.rate_ceiling = Number(rate);
  }
  const moved = (now: string | null, then: string) => now !== null && Date.parse(now) !== Date.parse(then);
  if (moved(form.windowStart, record.window_start)) out.window_start = form.windowStart;
  if (moved(form.windowEnd, record.window_end)) out.window_end = form.windowEnd;
  return out;
}

/** What the activation of a draft records beside the project's own fields:
 *  only what was filled in. */
export interface ActivationForm {
  outOfScope: string;
  hours: HoursForm;
  approverTitle: string;
  approverOrganization: string;
  approverContact: string;
  rateCeiling: string;
  emergencyContact: string;
  dataHandling: string;
}

export const EMPTY_ACTIVATION: ActivationForm = {
  outOfScope: "",
  hours: { from: "", to: "", days: [] },
  approverTitle: "",
  approverOrganization: "",
  approverContact: "",
  rateCeiling: "",
  emergencyContact: "",
  dataHandling: "",
};

export function activationTerms(form: ActivationForm): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const hosts = hostLines(form.outOfScope);
  if (hosts.length > 0) out.out_of_scope = hosts;
  if (form.hours.from.trim() && form.hours.to.trim()) {
    out.daily_hours = {
      from: form.hours.from.trim(),
      to: form.hours.to.trim(),
      days: [...form.hours.days].sort((a, b) => a - b),
    };
  }
  const text: [keyof ActivationForm, string][] = [
    ["approverTitle", "approver_title"],
    ["approverOrganization", "approver_organization"],
    ["approverContact", "approver_contact"],
    ["emergencyContact", "emergency_contact"],
    ["dataHandling", "data_handling"],
  ];
  for (const [field, name] of text) {
    const value = (form[field] as string).trim();
    if (value) out[name] = value;
  }
  const rate = form.rateCeiling.trim();
  if (rate && !rateProblem(rate)) out.rate_ceiling = Number(rate);
  return out;
}
