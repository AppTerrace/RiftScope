/* The app-wide license banner: only for a license in grace, expired, invalid
   or not activated, a week or less left to activate, or a limit at 90% or
   more; put away until the situation changes. */
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { Entitlements } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { LicenseBanner } from "./LicenseBanner";
import { editionSummary, licenseNotice } from "./notice";
import { useEntitlements } from "./useEntitlements";

const used = (e: Entitlements, key: keyof Entitlements["limits"], n: number): Entitlements => ({
  ...e,
  limits: { ...e.limits, [key]: { ...e.limits[key]!, used: n } },
});

describe("licenseNotice", () => {
  it("says nothing while the license is in force and every limit has room", () => {
    expect(licenseNotice(null)).toBeNull();
    expect(licenseNotice(entitlements("standard"))).toBeNull();
    // Unlimited (0) is never near its limit.
    expect(licenseNotice(used(entitlements("enterprise"), "seats", 900))).toBeNull();
  });

  it("warns through grace, then says the install runs as Community", () => {
    const grace = entitlements("professional", { state: "grace", grace_days_left: 1 });
    expect(licenseNotice(grace)).toMatchObject({
      tone: "neutral",
      text: "The Professional license has expired: 1 day of grace left, then RiftScope runs as Community.",
    });
    expect(licenseNotice(entitlements("community", { state: "expired" }))).toMatchObject({
      tone: "danger",
      text: "The license has expired: running as Community.",
    });
    expect(licenseNotice(entitlements("community", { state: "invalid" }))?.text).toBe(
      "The license is not valid: running as Community.",
    );
  });

  it("says a license not activated in time runs the install as Community", () => {
    const overdue = entitlements("community", { state: "unactivated", activation: "overdue", activation_days_left: 0 });
    expect(licenseNotice(overdue)).toEqual({
      key: "unactivated",
      tone: "danger",
      text: "The license is not activated: running as Community.",
    });
  });

  it("mentions activation still to do only in its last week, and the deadline that comes first", () => {
    const pending = (n: number, over: Partial<Entitlements> = {}) =>
      entitlements("professional", { activation: "pending", activation_days_left: n, ...over });
    expect(licenseNotice(pending(8))).toBeNull();
    expect(licenseNotice(pending(7))).toEqual({
      key: "activation:7",
      tone: "neutral",
      text: "The Professional license is not activated: 7 days left, then RiftScope runs as Community.",
    });
    // A new day, a new notice: one put away yesterday comes back.
    expect(licenseNotice(pending(1))).toMatchObject({
      key: "activation:1",
      text: "The Professional license is not activated: 1 day left, then RiftScope runs as Community.",
    });
    // In grace as well: whichever runs out first.
    expect(licenseNotice(pending(3, { state: "grace", grace_days_left: 10 }))?.key).toBe("activation:3");
    expect(licenseNotice(pending(5, { state: "grace", grace_days_left: 2 }))?.key).toBe("grace:2");
    // Activated, or never needing it: nothing to say.
    expect(licenseNotice(entitlements("professional", { activation: "activated" }))).toBeNull();
  });

  it("counts limits at 90% or more, but not concurrent scans, which only queue", () => {
    const standard = entitlements("standard");
    // Standard's one organization, in use, is the edition as designed.
    expect(standard.limits.organizations).toEqual({ used: 1, max: 1 });
    expect(licenseNotice(standard)).toBeNull();
    expect(licenseNotice(used(standard, "organizations", 2))?.text).toBe("Standard edition: 2 of 1 organizations in use.");
    expect(licenseNotice(used(standard, "active_targets", 44))).toBeNull();
    expect(licenseNotice(used(standard, "active_targets", 45))?.text).toBe("Standard edition: 45 of 50 active targets in use.");
    expect(licenseNotice(used(standard, "concurrent_scans", 2))).toBeNull();
    const both = used(used(standard, "seats", 5), "active_targets", 50);
    expect(licenseNotice(both)?.text).toBe("Standard edition: 5 of 5 tester seats and 50 of 50 active targets in use.");
  });

  it("sums up the edition for the status bar", () => {
    expect(editionSummary(entitlements("community"))).toBe("Community edition · no license installed");
    expect(editionSummary(entitlements("standard"))).toMatch(/^Standard edition · Subscription · until /);
    const perpetual = entitlements("enterprise", { term: "perpetual", expires_at: null });
    expect(editionSummary(perpetual)).toMatch(/^Enterprise edition · Perpetual · updates until /);
    const pending = entitlements("standard", { activation: "pending", activation_days_left: 12 });
    expect(editionSummary(pending)).toMatch(/^Standard edition · Subscription · until .* · activate within 12 days$/);
    const overdue = entitlements("community", { state: "unactivated", activation: "overdue", message: "Activate it." });
    expect(editionSummary(overdue)).toBe("Activate it.");
  });
});

describe("LicenseBanner", () => {
  beforeEach(() => localStorage.clear());
  afterEach(() => vi.unstubAllGlobals());

  const serve = (e: Entitlements) =>
    stubApi((method, path) => (method === "GET" && path === "/system/entitlements" ? e : undefined));

  it("shows nothing while the license is fine", async () => {
    const calls = serve(entitlements("professional"));
    renderApp(<LicenseBanner />, { permissions: ["system:manage"] });
    await vi.waitFor(() => expect(calls).toContain("GET /system/entitlements"));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("says an expired license runs as Community, links admins to Licensing, and can be put away", async () => {
    serve(entitlements("community", { state: "expired" }));
    const { unmount } = renderApp(<LicenseBanner />, { permissions: ["system:manage"] });
    const banner = await screen.findByRole("status");
    expect(banner).toHaveTextContent("The license has expired: running as Community.");
    expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");

    await userEvent.click(screen.getByRole("button", { name: "Dismiss license notice" }));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    unmount();

    // Put away, it stays away for the same situation...
    renderApp(<LicenseBanner />, { permissions: ["system:manage"] });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("comes back when the situation changes", async () => {
    localStorage.setItem("rs-license-banner", "expired");
    serve(used(entitlements("community"), "active_targets", 5));
    renderApp(<LicenseBanner />, { permissions: ["system:manage"] });
    expect(await screen.findByRole("status")).toHaveTextContent("Community edition: 5 of 5 active targets in use.");
    expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
  });

  it("keeps a limit notice for whoever can act on it", async () => {
    const calls = serve(used(entitlements("community"), "active_targets", 5));
    renderApp(<LicenseBanner />, { permissions: [] });
    // The entitlements arrive, and still nothing is shown to someone who cannot manage licenses.
    await vi.waitFor(() => expect(calls).toContain("GET /system/entitlements"));
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  const unactivated = entitlements("community", {
    state: "unactivated",
    activation: "overdue",
    activation_days_left: 0,
    message: "This license must be activated on this installation…",
  });

  it("warns every staff user when the license was not activated in time, and links admins to Licensing", async () => {
    serve(unactivated);
    const { unmount } = renderApp(<LicenseBanner />, { permissions: [] });
    const banner = await screen.findByRole("status");
    expect(banner).toHaveTextContent("The license is not activated: running as Community.");
    expect(banner).toHaveClass("bg-danger-weak");
    expect(screen.queryByRole("link", { name: "Licensing" })).not.toBeInTheDocument();
    unmount();

    renderApp(<LicenseBanner />, { permissions: ["system:manage"] });
    expect(await screen.findByRole("status")).toHaveTextContent("The license is not activated: running as Community.");
    expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
  });

  it("puts the not-activated warning away like any other, until the situation changes", async () => {
    /** Says when the entitlements are in, so "no banner" is not "not loaded yet". */
    function Loaded() {
      return useEntitlements().data ? <span>entitlements loaded</span> : null;
    }
    serve(unactivated);
    const { unmount } = renderApp(<LicenseBanner />, { permissions: ["system:manage"] });
    await userEvent.click(await screen.findByRole("button", { name: "Dismiss license notice" }));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    unmount();

    renderApp(
      <>
        <LicenseBanner />
        <Loaded />
      </>,
      { permissions: ["system:manage"] },
    );
    expect(await screen.findByText("entitlements loaded")).toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("is softer while activation is pending with a week or less left", async () => {
    serve(entitlements("standard", { activation: "pending", activation_days_left: 3 }));
    renderApp(<LicenseBanner />, { permissions: ["system:manage"] });
    const banner = await screen.findByRole("status");
    expect(banner).toHaveTextContent("The Standard license is not activated: 3 days left, then RiftScope runs as Community.");
    expect(banner).not.toHaveClass("bg-danger-weak");
    expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
  });
});
