import { describe, expect, it } from "vitest";

import type { Project, ProjectRow } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";
import {
  activationBlocker,
  firstScanNeeds,
  isPrivateHost,
  projectNeeds,
  roeMissingWords,
  windowLine,
  windowState,
} from "./readiness";

const DOC = { id: "d1", filename: "roe.pdf", size: 1, sha256: "x" } as Project["roe_document"];
const roe = (over: Partial<Pick<Project, "roe_document" | "roe_signed_by" | "roe_signed_on">> = {}) => ({
  roe_document: DOC,
  roe_signed_by: "A. Signer",
  roe_signed_on: "2026-01-01",
  ...over,
});

const NOW = Date.parse("2026-11-26T12:00:00Z");
const DAY = 864e5;
const at = (days: number) => new Date(NOW + days * DAY).toISOString();

describe("what activation needs", () => {
  it("names what the Activate button waits for", () => {
    expect(activationBlocker(roe())).toBeNull();
    expect(activationBlocker(roe({ roe_document: null }))).toBe("the RoE is missing");
    expect(activationBlocker(roe({ roe_document: null, roe_signed_by: "", roe_signed_on: null }))).toBe(
      "the RoE is missing",
    );
    expect(activationBlocker(roe({ roe_signed_by: "  " }))).toBe("the signer is missing");
    expect(activationBlocker(roe({ roe_signed_on: null }))).toBe("the signing date is missing");
    expect(activationBlocker(roe({ roe_signed_by: "", roe_signed_on: null }))).toBe("the signer and date are missing");
  });

  it("lists what the RoE lacks in words", () => {
    expect(roeMissingWords(roe())).toBe("");
    expect(roeMissingWords(roe({ roe_document: null, roe_signed_on: null }))).toBe(
      "the signed document and the date it was signed",
    );
  });
});

describe("the window", () => {
  const p = (over: Partial<Project>) =>
    ({ status: "active", window_start: at(-10), window_end: at(10), ...over }) as Project;

  it("is never open for a closed project, nor open for testing while a draft", () => {
    expect(windowState(p({}), NOW)).toEqual({ label: "Open now", tone: "accent" });
    expect(windowState(p({ status: "closed" }), NOW)).toEqual({ label: "Project closed", tone: "outline" });
    expect(windowState(p({ status: "draft" }), NOW)).toEqual({ label: "Open, not active", tone: "outline" });
    expect(windowState(p({ window_start: at(3) }), NOW).label).toBe("Not yet open");
    expect(windowState(p({ window_end: at(-1) }), NOW).label).toBe("Ended");
  });

  it("says its days and how it stands", () => {
    expect(windowLine(p({ window_start: "2027-01-12", window_end: "2027-02-06" }), NOW)).toMatch(
      /^12 Jan – 6 Feb 2027 · opens /,
    );
    expect(windowLine(p({ window_end: at(-2) }), NOW)).toMatch(/ · ended 2 days ago$/);
    expect(windowLine(p({ status: "closed" }), NOW)).not.toContain("·");
  });
});

describe("private addresses", () => {
  it("knows a private, loopback or link-local address, alone or as a range", () => {
    for (const host of ["10.40.12.0/24", "127.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.0/26", "169.254.0.1", "::1", "fd00::1", "fe80::1"]) {
      expect(isPrivateHost(host), host).toBe(true);
    }
    for (const host of ["8.8.8.8", "172.32.0.1", "shop.example.test", "2001:db8::1", "192.169.0.1"]) {
      expect(isPrivateHost(host), host).toBe(false);
    }
  });
});

const target = (over: Partial<TargetSummary>): TargetSummary =>
  ({
    id: "t",
    type: "web_app",
    hostname: "shop.example",
    status: "ready",
    verification_status: "verified",
    ...over,
  }) as TargetSummary;

describe("before the first scan", () => {
  const grants = { allow_port_scan: false, allow_private_ips: false };

  it("asks for a target when there is none", () => {
    expect(firstScanNeeds(grants, [])).toMatchObject({ noTargets: true, count: 1 });
  });

  it("counts a line for verification and one for what the RoE must cover", () => {
    const range = target({ id: "r", type: "network_range", hostname: "10.0.0.0/24", verification_status: "unverified" });
    const needs = firstScanNeeds(grants, [target({}), range]);
    expect(needs.unverified.map((t) => t.id)).toEqual(["r"]);
    expect(needs.ranges.map((t) => t.id)).toEqual(["r"]);
    expect(needs.privateTargets.map((t) => t.id)).toEqual(["r"]);
    expect(needs.grants).toEqual(["allow_private_ips", "allow_port_scan"]);
    expect(needs.count).toBe(2);
    // Once the project records them, only verification is left.
    expect(firstScanNeeds({ allow_port_scan: true, allow_private_ips: true }, [target({}), range]).count).toBe(1);
  });

  it("leaves out what is never scanned: an app, a retired target", () => {
    const needs = firstScanNeeds(grants, [
      target({ type: "mobile_app", verification_status: "unverified", hostname: "com.example" }),
      target({ status: "retired", verification_status: "unverified", hostname: "10.0.0.1" }),
    ]);
    expect(needs.count).toBe(0);
  });
});

describe("what a row of the list needs", () => {
  const row = (over: Partial<ProjectRow>) =>
    ({
      status: "active",
      window_start: at(-10),
      window_end: at(10),
      ...roe(),
      unverified_targets: 0,
      plans_waiting: 0,
      ...over,
    }) as ProjectRow;
  const labels = (r: ProjectRow) => projectNeeds(r, NOW).map((n) => n.label);

  it("says what each project waits for", () => {
    expect(labels(row({}))).toEqual([]);
    expect(labels(row({ unverified_targets: 2, plans_waiting: 1 }))).toEqual(["2 unverified", "1 plan waiting"]);
    expect(labels(row({ plans_waiting: 3 }))).toEqual(["3 plans waiting"]);
    expect(labels(row({ status: "draft", roe_document: null }))).toEqual(["RoE missing"]);
    expect(labels(row({ status: "draft", roe_signed_on: null }))).toEqual(["RoE not signed"]);
    expect(labels(row({ status: "draft" }))).toEqual(["To activate"]);
    expect(labels(row({ window_end: at(-1) }))).toEqual(["Window ended"]);
    expect(labels(row({ status: "closed", unverified_targets: 4 }))).toEqual([]);
    // Someone who cannot read targets gets nulls: nothing said of them.
    expect(labels(row({ unverified_targets: null, plans_waiting: null }))).toEqual([]);
  });
});
