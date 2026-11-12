/* Licensing & Offline: the edition in force, its limits and features, this
   installation's id; a license goes up as one small request, a content bundle
   in pieces. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { calendarDate } from "@/lib/format";
import type { Entitlements, LicenseStatus } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi, uploadStub } from "@/test/harness";
import { OfflinePage } from "./OfflinePage";

const INSTALLATION = "rsi_4b1f0c9e2d8a47e6b3c5a1f9e0d7c2b8";

const LICENSE: LicenseStatus = {
  installed: false,
  state: "unlicensed",
  org: null,
  license_id: null,
  edition: "community",
  edition_label: "Community",
  term: null,
  add_ons: [],
  limits: { seats: 2, active_targets: 5, concurrent_scans: 1, organizations: 1 },
  instance: null,
  target_cap: 5,
  targets_used: 0,
  modules: [],
  issued_at: null,
  expires_at: null,
  updates_until: null,
  days_to_expiry: null,
  grace_days_left: null,
  message: "No license installed: running as Community edition.",
};
const STANDARD: LicenseStatus = {
  ...LICENSE,
  installed: true,
  state: "valid",
  org: "Acme",
  license_id: "RS-3F2A9C1B7D4E",
  edition: "standard",
  edition_label: "Standard",
  term: "subscription",
  limits: { seats: 5, active_targets: 50, concurrent_scans: 2, organizations: 1 },
  target_cap: 50,
  targets_used: 12,
  modules: ["reporting", "scanning"],
  issued_at: "2026-11-12",
  expires_at: "2027-11-12",
  updates_until: "2027-11-12",
  days_to_expiry: 365,
  grace_days_left: 14,
  message: "Licensed to Acme; 365 day(s) remaining",
};
const STATUS = {
  air_gapped: true,
  vendor_key_id: "k1",
  dev_vendor_key: false,
  installation_id: INSTALLATION,
  license: LICENSE,
  active_bundle: null,
};
const BUNDLE = {
  id: "b1",
  bundle_version: "2026.10.27",
  bundle_date: "2026-10-27",
  key_id: "k1",
  sha256: "ab".repeat(32),
  counts: {},
  kinds: ["nvd_cve"],
  active: true,
  created_at: "2026-11-01T00:00:00Z",
};

/** The value next to a label in the license's details. */
const detail = (label: string) => screen.getByText(label, { selector: "dt" }).nextElementSibling?.textContent;

describe("OfflinePage uploads", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serve() {
    const sent: { path: string; body: FormData }[] = [];
    const calls = stubApi((method, path, body) => {
      const piece = uploadStub(method, path, body);
      if (piece !== undefined) return piece;
      if (path === "/system/offline") return STATUS;
      if (path === "/system/bundles" && method === "GET") return [];
      if (method === "POST" && (path === "/system/bundles" || path === "/system/license")) {
        sent.push({ path, body: body as FormData });
        return path === "/system/bundles" ? BUNDLE : STANDARD;
      }
      return undefined;
    });
    return { calls, sent };
  }

  const pick = async (label: string, file: File) => {
    const button = await screen.findByRole("button", { name: label });
    // Each button owns the file input just before it.
    await userEvent.upload(button.previousElementSibling as HTMLInputElement, file);
  };

  it("sends a bundle in pieces and imports it by naming the upload", async () => {
    const { calls, sent } = serve();
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    await pick("Import bundle", new File([new Uint8Array(32)], "content.riftbundle"));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(calls).toContain("POST /uploads");
    expect(calls).toContain("PUT /uploads/u1?offset=0");
    expect(sent[0]!.body.get("upload")).toBe("u1");
    expect(sent[0]!.body.get("file")).toBeNull();
  });

  it("sends a license, a few kilobytes, as the one request it always was", async () => {
    const { calls, sent } = serve();
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    await pick("Install license", new File(["{}"], "acme.riftlicense"));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]!.path).toBe("/system/license");
    expect(sent[0]!.body.get("file")).toBeInstanceOf(File);
    expect(calls).not.toContain("POST /uploads");
  });

  it("asks for the entitlements again once a license is installed", async () => {
    const { calls, sent } = serve();
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    const asked = () => calls.filter((c) => c === "GET /system/entitlements").length;
    await waitFor(() => expect(asked()).toBe(1));
    await pick("Install license", new File(["{}"], "acme.riftlicense"));
    await waitFor(() => expect(sent).toHaveLength(1));
    await waitFor(() => expect(asked()).toBe(2));
  });
});

describe("OfflinePage licensing", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serve(license: LicenseStatus, ent: Entitlements) {
    return stubApi((_method, path) => {
      if (path === "/system/offline") return { ...STATUS, license };
      if (path === "/system/bundles") return [];
      if (path === "/system/entitlements") return ent;
      return undefined;
    });
  }

  it("shows the Community edition when no license is installed, and what it includes", async () => {
    serve(LICENSE, entitlements("community"));
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    expect(await screen.findByText("No license installed: running as Community edition.")).toBeInTheDocument();
    expect(screen.getByText(/Community is free, for evaluation and a single tester/)).toBeInTheDocument();
    expect(screen.getByText("No license installed")).toBeInTheDocument();

    // Its limits, each with how much is in use.
    const panel = screen.getByRole("heading", { name: "What Community includes" }).closest("section")!;
    expect(within(panel).getByText("Tester seats").parentElement).toHaveTextContent("1 / 2");
    expect(within(panel).getByText("Active targets").parentElement).toHaveTextContent("0 / 5");
    expect(within(panel).getByText("Concurrent scans").parentElement).toHaveTextContent("0 / 1");
    expect(within(panel).getByText("Organizations").parentElement).toHaveTextContent("1 / 1");
    // Its features, and the edition that adds each one it lacks.
    expect(within(panel).getByText("Scanning and retests").closest("li")).toHaveTextContent("Included: Scanning and retests");
    const tokens = within(panel).getByText("API tokens").closest("li")!;
    expect(tokens).toHaveTextContent("Not included: API tokens");
    expect(tokens).toHaveTextContent("Standard");
    expect(within(panel).getByText("Mobile app analysis").closest("li")).toHaveTextContent("Enterprise or Mobile add-on");

    // The installation's id, to bind an offline license to it.
    expect(screen.getByText(INSTALLATION)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy Installation ID" })).toBeInTheDocument();
    expect(screen.getByText("Send this to your vendor to bind an offline license.")).toBeInTheDocument();

    // Community does not import definition updates.
    expect(screen.getByRole("button", { name: "Import bundle" })).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Standard: Definition updates need Standard or above. This install runs Community." }),
    ).toBeInTheDocument();
    // An installed license is all that can be uploaded here.
    expect(screen.getByRole("button", { name: "Install license" })).toBeEnabled();
  });

  it("shows a Standard subscription: its term, dates and how much of each limit is used", async () => {
    const ent = entitlements("standard", {
      limits: {
        seats: { used: 3, max: 5 },
        active_targets: { used: 12, max: 50 },
        concurrent_scans: { used: 1, max: 2 },
        organizations: { used: 1, max: 1 },
      },
    });
    serve(STANDARD, ent);
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    expect(await screen.findByText("Licensed to Acme; 365 day(s) remaining")).toBeInTheDocument();
    expect(screen.getByText(`Subscription · until ${calendarDate("2027-11-12")}`)).toBeInTheDocument();
    expect(screen.getByText("expires in 365 days")).toBeInTheDocument();
    expect(detail("Edition")).toBe("Standard");
    expect(detail("Term")).toBe("Subscription");
    expect(detail("Organization")).toBe("Acme");
    expect(detail("Expires")).toBe(calendarDate("2027-11-12"));
    expect(detail("Updates until")).toBe(calendarDate("2027-11-12"));
    expect(detail("Bound to")).toBe("Any installation");
    expect(screen.getByText("Add-ons").nextElementSibling).toHaveTextContent("None");
    expect(screen.queryByText(/Community is free/)).not.toBeInTheDocument();

    const panel = await screen.findByRole("heading", { name: "What Standard includes" });
    const section = panel.closest("section")!;
    expect(within(section).getByText("Tester seats").parentElement).toHaveTextContent("3 / 5");
    expect(within(section).getByText("Active targets").parentElement).toHaveTextContent("12 / 50");
    expect(within(section).getByText("API tokens").closest("li")).toHaveTextContent("Included: API tokens");
    expect(within(section).getByText("Issue-tracker sync").closest("li")).toHaveTextContent("Professional");
    // Modules stay, as a detail, for builds that predate editions.
    expect(within(section).getByText("Modules for older builds: reporting · scanning")).toBeInTheDocument();

    expect(screen.getByRole("button", { name: "Import bundle" })).toBeEnabled();
  });

  it("calls out a perpetual license: it never expires, updates run to a date, and its add-ons", async () => {
    const perpetual: LicenseStatus = {
      ...STANDARD,
      edition: "professional",
      edition_label: "Professional",
      term: "perpetual",
      add_ons: ["mobile"],
      instance: INSTALLATION,
      expires_at: null,
      updates_until: "2028-03-31",
      days_to_expiry: null,
      message: "Perpetual license for Acme",
    };
    serve(perpetual, entitlements("professional", { term: "perpetual", expires_at: null, updates_until: "2028-03-31" }));
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    expect(await screen.findByText("Perpetual license for Acme")).toBeInTheDocument();
    expect(screen.getByText("Perpetual", { selector: "span" })).toBeInTheDocument();
    expect(screen.getByText("Perpetual · never expires")).toBeInTheDocument();
    expect(detail("Term")).toBe("Perpetual");
    expect(detail("Expires")).toBe("Never");
    expect(detail("Updates until")).toBe(calendarDate("2028-03-31"));
    expect(detail("Bound to")).toBe(INSTALLATION);
    expect(screen.getByText("Add-ons").nextElementSibling).toHaveTextContent("Mobile add-on");
    expect(screen.getByText(/The installed license is bound to it\./)).toBeInTheDocument();
    expect(screen.queryByText(/expires in/)).not.toBeInTheDocument();
  });

  it("says an invalid license leaves the install running as Community", async () => {
    const invalid: LicenseStatus = {
      ...STANDARD,
      state: "invalid",
      edition: "community",
      edition_label: "Community",
      message: `This license is bound to installation rsi_${"0".repeat(32)}; this installation is ${INSTALLATION}. Running as Community edition.`,
    };
    serve(invalid, entitlements("community", { state: "invalid", message: invalid.message }));
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    expect(await screen.findByText(invalid.message)).toBeInTheDocument();
    const license = screen.getByRole("heading", { name: "License" }).closest("section")!;
    expect(within(license).getByText("Invalid")).toBeInTheDocument();
    expect(screen.getByText("running as Community")).toBeInTheDocument();
    expect(screen.getByText("Running as Community")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "What Community includes" })).toBeInTheDocument();
  });
});
