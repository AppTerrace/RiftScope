import { describe, expect, it } from "vitest";

import type { Authorization } from "@/lib/types";
import {
  activationTerms,
  amendFormOf,
  amendTerms,
  EMPTY_ACTIVATION,
  hostLines,
  hoursProblem,
  hoursText,
  outsideRecord,
  permits,
  permitted,
  rateProblem,
} from "./authorization";

const record = (over: Partial<Authorization> = {}): Authorization => ({
  id: "a1",
  project_id: "p1",
  version: 1,
  origin: "activation",
  in_force: true,
  approver_name: "A. Signer",
  approver_title: "CISO",
  approver_organization: "Acme",
  approver_contact: "",
  signed_on: "2026-01-01",
  window_start: "2026-01-01T00:00:00Z",
  window_end: "2027-01-01T00:00:00Z",
  timezone: "UTC",
  daily_hours: null,
  scope: [{ target_id: "t1", type: "web_app", hostname: "shop.example", base_url: "https://shop.example" }],
  out_of_scope: ["pay.example"],
  sign_in_hosts: [],
  techniques: { port_scan: true, private_addresses: false },
  rate_ceiling: null,
  emergency_contact: "",
  data_handling: "",
  document_id: "d1",
  document_sha256: "ab".repeat(32),
  document_filename: "roe.pdf",
  note: "",
  created_by_name: "Lead",
  created_at: "2026-01-01T00:00:00Z",
  ...over,
});

describe("what a record permits", () => {
  it("leaves every switch free where there is no record yet", () => {
    expect(permits({ authorization: null }, "allow_destructive")).toBe(true);
    expect(permits({}, "allow_port_scan")).toBe(true);
  });

  it("holds a switch to the record's techniques", () => {
    const e = { authorization: record() };
    expect(permits(e, "allow_port_scan")).toBe(true);
    expect(permits(e, "allow_private_ips")).toBe(false);
    expect(permits(e, "allow_destructive")).toBe(false);
    expect(permitted(record())).toEqual(["Port scans"]);
  });
});

describe("the hours of the day", () => {
  it("reads any hour, every day, or the days named", () => {
    expect(hoursText(null)).toBe("Any hour");
    expect(hoursText({ from: "22:00", to: "05:00", days: [1, 2, 3, 4, 5, 6, 7] })).toBe("22:00 to 05:00");
    expect(hoursText({ from: "09:00", to: "17:00", days: [6, 7] })).toBe("09:00 to 17:00 on Sat, Sun");
  });

  it("says what is wrong with them as typed", () => {
    expect(hoursProblem({ from: "", to: "", days: [] })).toBeNull();
    expect(hoursProblem({ from: "22:00", to: "05:00", days: [] })).toBeNull();
    expect(hoursProblem({ from: "22:00", to: "", days: [] })).toMatch(/24-hour/);
    expect(hoursProblem({ from: "9", to: "17:00", days: [] })).toMatch(/24-hour/);
    expect(hoursProblem({ from: "09:00", to: "09:00", days: [] })).toMatch(/different/);
  });
});

describe("hosts typed a line each", () => {
  it("drops blanks and repeats, and takes commas", () => {
    expect(hostLines(" Pay.example \n\n10.0.0.0/8, pay.example\n*.corp.example")).toEqual([
      "pay.example",
      "10.0.0.0/8",
      "*.corp.example",
    ]);
  });
});

describe("targets the record does not cover", () => {
  const t = (id: string, hostname: string, status = "ready") => ({
    id,
    hostname,
    base_url: `https://${hostname}`,
    status,
  });

  it("names a target added since, and one whose address changed", () => {
    const outside = outsideRecord(record(), [t("t1", "shop.example"), t("t2", "new.example")]);
    expect(outside.map((x) => x.id)).toEqual(["t2"]);
    expect(outsideRecord(record(), [t("t1", "moved.example")]).map((x) => x.id)).toEqual(["t1"]);
  });

  it("leaves out a retired target, and everything where there is no record", () => {
    expect(outsideRecord(record(), [t("t9", "old.example", "retired")])).toEqual([]);
    expect(outsideRecord(null, [t("t2", "new.example")])).toEqual([]);
  });
});

describe("what an amendment sends", () => {
  it("sends the note alone where nothing else changed", () => {
    const r = record();
    expect(amendTerms(r, { ...amendFormOf(r), note: " Same terms, new letter " })).toEqual({
      note: "Same terms, new letter",
    });
  });

  it("names only the terms that changed", () => {
    const r = record();
    const form = amendFormOf(r);
    form.note = "One more week, and the internal range";
    form.techniques.private_addresses = true;
    form.outOfScope = "pay.example\nhr.example";
    form.hours = { from: "22:00", to: "05:00", days: [] };
    form.windowEnd = "2027-01-08T00:00:00.000Z";
    form.emergencyContact = "SOC, +62 21 555 0100";
    expect(amendTerms(r, form)).toEqual({
      note: "One more week, and the internal range",
      techniques: { private_addresses: true },
      out_of_scope: ["pay.example", "hr.example"],
      daily_hours: { from: "22:00", to: "05:00", days: [] },
      window_end: "2027-01-08T00:00:00.000Z",
      emergency_contact: "SOC, +62 21 555 0100",
    });
  });

  it("takes the hours away where the form empties them, and withdraws a technique", () => {
    const r = record({ daily_hours: { from: "22:00", to: "05:00", days: [1, 2, 3, 4, 5, 6, 7] } });
    const form = amendFormOf(r);
    form.note = "Any hour from now on";
    expect(amendTerms(r, form)).toEqual({ note: "Any hour from now on" });
    form.hours = { from: "", to: "", days: [] };
    form.techniques.port_scan = false;
    expect(amendTerms(r, form)).toEqual({
      note: "Any hour from now on",
      clear_daily_hours: true,
      techniques: { port_scan: false },
    });
  });
});

describe("the sign-in hosts of the record", () => {
  it("are sent by an amendment only when the list changes, whatever its order", () => {
    const r = record({ sign_in_hosts: ["idp.example", "login.example"] });
    const form = amendFormOf(r);
    form.note = "Single sign-on moved";
    expect(form.signInHosts).toBe("idp.example\nlogin.example");
    form.signInHosts = "login.example\nidp.example\n";
    expect(amendTerms(r, form)).toEqual({ note: "Single sign-on moved" });
    form.signInHosts = "login.example\nsso.example";
    expect(amendTerms(r, form)).toEqual({
      note: "Single sign-on moved",
      sign_in_hosts: ["login.example", "sso.example"],
    });
    form.signInHosts = "";
    expect(amendTerms(r, form)).toEqual({ note: "Single sign-on moved", sign_in_hosts: [] });
  });
});

describe("the rate ceiling of the record", () => {
  it("is a whole number from 1 to 1,000, or empty", () => {
    for (const ok of ["", " ", "1", "5", "1000"]) expect(rateProblem(ok)).toBeNull();
    for (const bad of ["0", "1001", "2.5", "-3", "five"]) expect(rateProblem(bad)).toBe("A whole number, 1 to 1,000");
  });

  it("is sent by an amendment only when it changes, and taken away when emptied", () => {
    const r = record({ rate_ceiling: 5 });
    const form = amendFormOf(r);
    form.note = "Slower, at the client's asking";
    expect(form.rateCeiling).toBe("5");
    expect(amendTerms(r, form)).toEqual({ note: "Slower, at the client's asking" });
    form.rateCeiling = " 2 ";
    expect(amendTerms(r, form)).toEqual({ note: "Slower, at the client's asking", rate_ceiling: 2 });
    form.rateCeiling = "";
    expect(amendTerms(r, form)).toEqual({ note: "Slower, at the client's asking", clear_rate_ceiling: true });
    // Nothing unreadable is sent.
    form.rateCeiling = "fast";
    expect(amendTerms(r, form)).toEqual({ note: "Slower, at the client's asking" });
  });

  it("is sent with an activation where one was typed", () => {
    expect(activationTerms({ ...EMPTY_ACTIVATION, rateCeiling: "4" })).toEqual({ rate_ceiling: 4 });
    expect(activationTerms({ ...EMPTY_ACTIVATION, rateCeiling: "0" })).toEqual({});
  });
});

describe("what an activation sends", () => {
  it("sends nothing for an empty form, and only what was filled in", () => {
    expect(activationTerms(EMPTY_ACTIVATION)).toEqual({});
    expect(
      activationTerms({
        ...EMPTY_ACTIVATION,
        outOfScope: "pay.example",
        hours: { from: "09:00", to: "17:00", days: [5, 1] },
        emergencyContact: " SOC ",
      }),
    ).toEqual({
      out_of_scope: ["pay.example"],
      daily_hours: { from: "09:00", to: "17:00", days: [1, 5] },
      emergency_contact: "SOC",
    });
  });
});
