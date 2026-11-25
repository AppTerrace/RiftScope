/* Licensing & Offline: the edition in force, its limits and features, this
   installation's id; a license goes up as one small request, from its file or
   pasted as a key, a content bundle in pieces; a license that must be
   activated shows the request for the vendor and takes the activation key. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { calendarDate, dateTime } from "@/lib/format";
import { toastStore } from "@/lib/toast";
import type { ActivationStatus, Entitlements, LicenseStatus, UpdateStatus } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { apiError, renderApp, stubApi, uploadStub } from "@/test/harness";
import { OfflinePage } from "./OfflinePage";

const INSTALLATION = "rsi_4b1f0c9e2d8a47e6b3c5a1f9e0d7c2b8";
/** A license key as a vendor's email carries it: long, in groups, over lines. */
const KEY =
  "RSK1-07RFY-M6TSW-89VTP-3NY13-AYM0P-F96ND-JYBPZ-W242Q-SRFGA-MV89G-T1M94-\n" +
  "QX7Z2-4HB0D-91KMT-ZC3VW-8PE6R-YN2SA-0F5GJ-HT7XQ-D4M1B-K9WCE-6RZP3-V8N2Y";
const REQUEST =
  "RSR1-0E8KG-7Y2QM-T4WDX-91HCF-6NBZR-3PV5J-A0S8E-KM2TQ-7GXWD-4YH9C-1RFNB-" +
  "ZV6P3-JS0EA-8QK5T-M2DXW-Y7HC4-9FRBN";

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
  activation: "none",
  activation_days_left: null,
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
  activation: "not_required",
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
/** A Professional license issued with activation required, not yet bound here. */
const UNBOUND: LicenseStatus = {
  ...STANDARD,
  license_id: "RS-ACTIVATE0001",
  edition: "professional",
  edition_label: "Professional",
  limits: { seats: 10, active_targets: 250, concurrent_scans: 4, organizations: 0 },
  target_cap: 250,
  activation: "pending",
  activation_days_left: 12,
};
/** The same once its 30 days have run out: Community, as the API says it. */
const OVERDUE_MESSAGE =
  "This license must be activated on this installation, and its 30 days without activation are over. " +
  "Running as Community edition until it is activated.";
const OVERDUE: LicenseStatus = {
  ...UNBOUND,
  edition: "community",
  edition_label: "Community",
  limits: { seats: 2, active_targets: 5, concurrent_scans: 1, organizations: 1 },
  target_cap: 5,
  updates_until: null,
  activation: "overdue",
  activation_days_left: 0,
  message: OVERDUE_MESSAGE,
};
/** GET /system/license/activation for an installed `license`. */
const activationOf = (license: LicenseStatus): ActivationStatus => ({
  status: license.activation,
  days_left: license.activation_days_left,
  request: license.activation === "pending" || license.activation === "overdue" ? REQUEST : null,
  installation_id: INSTALLATION,
  license_id: license.installed ? license.license_id : null,
});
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

/** An install that can reach the vendor's Update Server. */
const ONLINE = { ...STATUS, air_gapped: false, online_updates: true, update_mode: "manual", license: STANDARD };
/** GET /system/definitions/updates on a new install: manual, never checked. */
const UPDATES: UpdateStatus = {
  mode: "manual",
  configured_mode: "manual",
  forced_off: "",
  interval_hours: 6,
  changed_by: "",
  changed_at: null,
  next_check_at: null,
  failures: 0,
  last_check_at: null,
  last_trigger: "",
  last_outcome: "",
  last_error: "",
  last_success_at: null,
  last_summary: {},
  packages: [],
};

/** The value next to a label in the license's details. */
const detail = (label: string) => screen.getByText(label, { selector: "dt" }).nextElementSibling?.textContent;

/** A panel of the page, by its title. */
const panel = async (title: string) => within((await screen.findByRole("heading", { name: title })).closest("section")!);

/** What an ⓘ tip says: it is opened, read and closed again. */
async function tipText(name: string): Promise<string> {
  await userEvent.click(screen.getByRole("button", { name }));
  const text = (await screen.findByRole("dialog", { name })).textContent ?? "";
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog", { name })).not.toBeInTheDocument());
  return text;
}

/** The files the page hands the browser to save: their names and contents. */
function catchDownloads() {
  const saved: { name: string; blob: Blob }[] = [];
  let made: Blob | null = null;
  Object.assign(URL, {
    createObjectURL: (blob: Blob) => {
      made = blob;
      return "blob:riftscope";
    },
    revokeObjectURL: () => {},
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    if (made) saved.push({ name: this.download, blob: made });
  });
  return saved;
}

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

  it("installs a pasted license key as the form field `key`, and shows why the server refuses one", async () => {
    const sent: unknown[] = [];
    let refuse = true;
    const calls = stubApi((method, path, body) => {
      if (path === "/system/offline") return STATUS;
      if (path === "/system/bundles") return [];
      if (path === "/system/entitlements") return entitlements("community");
      if (path === "/system/license/activation") return activationOf(LICENSE);
      if (method === "POST" && path === "/system/license") {
        sent.push(body);
        return refuse ? apiError(422, "The license key is incomplete or mistyped; paste the whole of it") : STANDARD;
      }
      return undefined;
    });
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    const asked = (call: string) => calls.filter((c) => c === call).length;
    await waitFor(() => expect(asked("GET /system/license/activation")).toBe(1));

    await userEvent.click(await screen.findByRole("button", { name: "Install license" }));
    expect(await screen.findByRole("menuitem", { name: "Upload file" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("menuitem", { name: "Paste a license key" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Paste a license key" }));
    const box = dialog.getByRole("textbox", { name: "License key" });
    expect(box).toHaveClass("font-mono");
    expect(dialog.getByRole("button", { name: "Install" })).toBeDisabled();

    // Cut short: the server's reason, on the field.
    await userEvent.click(box);
    await userEvent.paste(KEY.slice(0, 40));
    await userEvent.click(dialog.getByRole("button", { name: "Install" }));
    expect(await dialog.findByRole("alert")).toHaveTextContent(
      "The license key is incomplete or mistyped; paste the whole of it",
    );
    expect(box).toHaveAttribute("aria-invalid", "true");
    // One multipart request, with the key and no file.
    expect(sent).toHaveLength(1);
    expect(sent[0]).toBeInstanceOf(FormData);
    expect((sent[0] as FormData).get("key")).toBe(KEY.slice(0, 40));
    expect((sent[0] as FormData).get("file")).toBeNull();

    // Whole, as pasted, line break and all: the server reads past it.
    refuse = false;
    const toasts = toastStore.getSnapshot().length;
    await userEvent.clear(box);
    expect(dialog.queryByRole("alert")).not.toBeInTheDocument();
    await userEvent.paste(KEY);
    await userEvent.click(dialog.getByRole("button", { name: "Install" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect((sent[1] as FormData).get("key")).toBe(KEY);
    expect(toastStore.getSnapshot().slice(toasts)).toEqual([
      expect.objectContaining({ title: "Standard license installed for Acme", tone: "success" }),
    ]);
    // The license, what it allows and its activation are asked for again.
    await waitFor(() => expect(asked("GET /system/entitlements")).toBe(2));
    await waitFor(() => expect(asked("GET /system/license/activation")).toBe(2));
    await waitFor(() => expect(asked("GET /system/offline")).toBe(2));
  });
});

describe("OfflinePage licensing", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serve(license: LicenseStatus, ent: Entitlements) {
    return stubApi((_method, path) => {
      if (path === "/system/offline") return { ...STATUS, license };
      if (path === "/system/bundles") return [];
      if (path === "/system/entitlements") return ent;
      if (path === "/system/license/activation") return activationOf(license);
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
    // Issued without activation: nothing to activate, nothing said about it.
    expect(screen.queryByRole("heading", { name: "Activate" })).not.toBeInTheDocument();
    expect(screen.queryByText("Activated for this installation")).not.toBeInTheDocument();
    expect(screen.getByText("Send this to your vendor to bind an offline license.")).toBeInTheDocument();
  });

  it("calls out a perpetual license: it never expires, updates run to a date, and its add-ons", async () => {
    const perpetual: LicenseStatus = {
      ...STANDARD,
      edition: "professional",
      edition_label: "Professional",
      term: "perpetual",
      add_ons: ["mobile"],
      // Bound to this installation: the API reads that as activated.
      instance: INSTALLATION,
      activation: "activated",
      expires_at: null,
      updates_until: "2028-03-31",
      days_to_expiry: null,
      message: "Perpetual license for Acme",
    };
    serve(
      perpetual,
      entitlements("professional", {
        term: "perpetual",
        expires_at: null,
        updates_until: "2028-03-31",
        activation: "activated",
      }),
    );
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    expect(await screen.findByText("Perpetual license for Acme")).toBeInTheDocument();
    expect(screen.getByText("Perpetual", { selector: "span" })).toBeInTheDocument();
    expect(screen.getByText("Perpetual · never expires")).toBeInTheDocument();
    expect(detail("Term")).toBe("Perpetual");
    expect(detail("Expires")).toBe("Never");
    expect(detail("Updates until")).toBe(calendarDate("2028-03-31"));
    expect(detail("Bound to")).toBe(INSTALLATION);
    expect(screen.getByText("Add-ons").nextElementSibling).toHaveTextContent("Mobile add-on");
    // Next to the installation's id, quietly; nothing left to activate.
    const installation = await panel("This installation");
    expect(installation.getByText("Activated for this installation")).toBeInTheDocument();
    expect(installation.queryByText(/Send this to your vendor/)).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Activate" })).not.toBeInTheDocument();
    expect(screen.queryByText(/expires in/)).not.toBeInTheDocument();
  });

  it("says an invalid license leaves the install running as Community", async () => {
    const invalid: LicenseStatus = {
      ...STANDARD,
      state: "invalid",
      edition: "community",
      edition_label: "Community",
      activation: "none",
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

describe("OfflinePage activation", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  /** Serves `license` until a key is installed, then `after`, if given. */
  function serve(license: LicenseStatus, ent: Entitlements, after?: { license: LicenseStatus; ent: Entitlements }) {
    const keys: (FormDataEntryValue | null)[] = [];
    let now = { license, ent };
    const calls = stubApi((method, path, body) => {
      if (path === "/system/offline") return { ...STATUS, license: now.license };
      if (path === "/system/bundles") return [];
      if (path === "/system/entitlements") return now.ent;
      if (path === "/system/license/activation") return activationOf(now.license);
      if (method === "POST" && path === "/system/license") {
        keys.push((body as FormData).get("key"));
        if (after) now = after;
        return now.license;
      }
      return undefined;
    });
    return { calls, keys };
  }

  it("while pending: the days left, the request to send the vendor, and where the activation key goes", async () => {
    const saved = catchDownloads();
    const activated: LicenseStatus = { ...UNBOUND, instance: INSTALLATION, activation: "activated", activation_days_left: null };
    const { calls, keys } = serve(UNBOUND, entitlements("professional", { activation: "pending", activation_days_left: 12 }), {
      license: activated,
      ent: entitlements("professional", { activation: "activated" }),
    });
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    const activate = await panel("Activate");
    expect(activate.getByText("12 days left to activate. Then RiftScope runs as Community until activated.")).toBeInTheDocument();
    // The license works meanwhile, and says what is left to do.
    expect(screen.getByText("Activate within 12 days")).toBeInTheDocument();
    expect(detail("Bound to")).toBe("Not activated");

    const steps = activate.getAllByRole("listitem");
    expect(steps).toHaveLength(3);
    expect(within(steps[0]!).getByText("Send this request to your vendor.")).toBeInTheDocument();
    expect(within(steps[1]!).getByText("They send back an activation key.")).toBeInTheDocument();
    expect(within(steps[2]!).getByText("Paste it here.")).toBeInTheDocument();

    // The request, whole, to copy...
    const request = await within(steps[0]!).findByText(REQUEST);
    expect(request).toHaveClass("font-mono", "wrap-anywhere");
    expect(within(steps[0]!).getByRole("button", { name: "Copy Activation request" })).toBeInTheDocument();
    // ...or to carry as a file: the request, the installation and the license, a line each.
    await userEvent.click(within(steps[0]!).getByRole("button", { name: "Download" }));
    expect(saved.map((f) => f.name)).toEqual(["riftscope-activation-request.txt"]);
    expect(await saved[0]!.blob.text()).toBe(`${REQUEST}\n${INSTALLATION}\nRS-ACTIVATE0001\n`);

    // The activation key the vendor sends back installs like any license key.
    const toasts = toastStore.getSnapshot().length;
    const box = within(steps[2]!).getByRole("textbox", { name: "Activation key" });
    expect(box).toHaveClass("font-mono");
    await userEvent.click(box);
    await userEvent.paste(KEY);
    await userEvent.click(within(steps[2]!).getByRole("button", { name: "Install" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Activate" })).not.toBeInTheDocument());
    expect(keys).toEqual([KEY]);
    expect(toastStore.getSnapshot().slice(toasts)).toEqual([
      expect.objectContaining({ title: "License activated", tone: "success" }),
    ]);
    expect(await (await panel("This installation")).findByText("Activated for this installation")).toBeInTheDocument();
    await waitFor(() => expect(detail("Bound to")).toBe(INSTALLATION));
    await waitFor(() => expect(calls.filter((c) => c === "GET /system/entitlements")).toHaveLength(2));
  });

  it("offers Activate online when the vendor's server is set up, and says why it was refused", async () => {
    const activated: LicenseStatus = { ...UNBOUND, instance: INSTALLATION, activation: "activated", activation_days_left: null };
    let license = UNBOUND;
    let refuse = true;
    stubApi((method, path) => {
      if (path === "/system/offline") return { ...STATUS, license };
      if (path === "/system/bundles") return [];
      if (path === "/system/entitlements") return entitlements("professional", { activation: license.activation });
      if (path === "/system/license/activation") return { ...activationOf(license), online: true };
      if (method === "POST" && path === "/system/license/activate-online") {
        if (refuse) return apiError(502, "Every installation this license allows is in use. Ask your vendor to release one, or to raise the limit.");
        license = activated;
        return license;
      }
      return undefined;
    });
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    const activate = await panel("Activate");
    // It says what leaves the installation before anyone presses it: the tip beside the button.
    await activate.findByRole("button", { name: "Activate online" });
    expect(await tipText("About Activate online")).toMatch(/Nothing about targets, scans or findings/);
    await userEvent.click(activate.getByRole("button", { name: "Activate online" }));
    expect(await activate.findByRole("alert")).toHaveTextContent("Every installation this license allows is in use");
    // The offline way is still there.
    expect(activate.getByText(REQUEST)).toBeInTheDocument();

    refuse = false;
    await userEvent.click(activate.getByRole("button", { name: "Activate online" }));
    expect(await screen.findByText("Activated for this installation")).toBeInTheDocument();
  });

  it("does not offer Activate online on an install without the vendor's server", async () => {
    serve(UNBOUND, entitlements("professional", { activation: "pending", activation_days_left: 12 }));
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    const activate = await panel("Activate");
    await activate.findByText(REQUEST);
    expect(activate.queryByRole("button", { name: "Activate online" })).not.toBeInTheDocument();
  });

  it("says when the key pasted to activate was not an activation key", async () => {
    // The license key again, say: it installs, and activation is still to do.
    const { keys } = serve(UNBOUND, entitlements("professional", { activation: "pending", activation_days_left: 12 }));
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    const activate = await panel("Activate");
    const toasts = toastStore.getSnapshot().length;
    await userEvent.click(activate.getByRole("textbox", { name: "Activation key" }));
    await userEvent.paste(KEY);
    await userEvent.click(activate.getByRole("button", { name: "Install" }));
    await waitFor(() => expect(keys).toEqual([KEY]));
    await waitFor(() =>
      expect(toastStore.getSnapshot().slice(toasts)).toEqual([
        expect.objectContaining({ title: "Not activated", tone: "error" }),
      ]),
    );
    expect(screen.getByRole("heading", { name: "Activate" })).toBeInTheDocument();
  });

  it("once overdue: the install runs as Community until the activation key is in", async () => {
    serve(
      OVERDUE,
      entitlements("community", {
        state: "unactivated",
        activation: "overdue",
        activation_days_left: 0,
        message: OVERDUE_MESSAGE,
      }),
    );
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    const activate = await panel("Activate");
    expect(
      activate.getByText("Not activated: running as Community until activated. Nothing is lost meanwhile."),
    ).toBeInTheDocument();
    expect(await activate.findByText(REQUEST)).toBeInTheDocument();
    expect(activate.getByRole("button", { name: "Download" })).toBeInTheDocument();
    expect(activate.getByRole("textbox", { name: "Activation key" })).toBeInTheDocument();
    expect(activate.queryByText(/days? left/)).not.toBeInTheDocument();

    // The license reads as not in force, whatever its own dates say.
    const license = await panel("License");
    expect(license.getByText("Not activated", { selector: "span" })).toBeInTheDocument();
    expect(license.getByText("running as Community")).toBeInTheDocument();
    expect(license.getByText(OVERDUE_MESSAGE)).toBeInTheDocument();
    expect(license.queryByText("Licensed")).not.toBeInTheDocument();
    expect(license.queryByText(/expires in/)).not.toBeInTheDocument();
    expect(detail("Bound to")).toBe("Not activated");
    expect(screen.getByText("Running as Community until activated")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "What Community includes" })).toBeInTheDocument();
  });
});

describe("OfflinePage package bundles", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists what each package of a v2 bundle did, and the releases in use", async () => {
    const result = {
      format: "v2",
      license_id: "RS-3F2A9C1B7D4E",
      created_at: "2026-11-12T09:00:00+00:00",
      withdrawn: [{ package: "probe-lists", version: "2026.10.01.1", reason: "Bad entry", now: null }],
      packages: [
        { package: "web-rules", title: "Web rules", version: "2026.11.03.1", sequence: 37, outcome: "installed", code: "", message: "", unused: ["page signatures"] },
        { package: "cve-db", title: "CVE database", version: "2026.11.11.1", sequence: 412, outcome: "refused", code: "entitlement", message: "Released on 2026-11-11, after the license's update subscription ended (2026-11-10); renew it to install newer definitions", unused: [] },
      ],
    };
    const installed = {
      id: "p1",
      package: "web-rules",
      title: "Web rules",
      version: "2026.11.03.1",
      sequence: 37,
      released_at: "2026-11-03",
      key_id: "0123456789abcdef",
      sha256: "a".repeat(64),
      counts: {},
      notes: "",
      active: true,
      revoked: false,
      revoked_reason: "",
      on_disk: true,
      created_at: "2026-11-12T09:30:00Z",
    };
    let done = false;
    stubApi((method, path, body) => {
      const piece = uploadStub(method, path, body);
      if (piece !== undefined) return piece;
      if (path === "/system/offline") return STATUS;
      if (path === "/system/bundles" && method === "GET") return [];
      if (path === "/system/definitions") return done ? [installed] : [];
      if (path === "/system/bundles" && method === "POST") {
        done = true;
        return result;
      }
      return undefined;
    });
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    const button = await screen.findByRole("button", { name: "Import bundle" });
    expect(screen.queryByRole("heading", { name: "Definition packages" })).not.toBeInTheDocument();
    await userEvent.upload(button.previousElementSibling as HTMLInputElement, new File([new Uint8Array(32)], "d.riftbundle"));

    expect(await screen.findByRole("heading", { name: "Definition packages" })).toBeInTheDocument();
    expect(screen.getByText("web-rules 2026.11.03.1")).toBeInTheDocument();
    expect(screen.getByText(/Carries page signatures, which this RiftScope does not read yet/)).toBeInTheDocument();
    expect(screen.getByText(/after the license's update subscription ended/)).toBeInTheDocument();
    expect(screen.getByText(/withdrawn by the vendor \(Bad entry\); now using what is built in/)).toBeInTheDocument();
    // The release in use, once the list is asked for again.
    expect(await screen.findByText("in use")).toBeInTheDocument();
  });

  it("checks the vendor's server for definitions when it is set up, and says what the check did", async () => {
    const check = {
      format: "v2",
      source: "online",
      license_id: "RS-3F2A9C1B7D4E",
      created_at: "2026-11-13T09:30:00+00:00",
      channel: "stable",
      updates_state: "active",
      updates_until: "2027-11-12",
      license_refreshed: false,
      license_note: "",
      reported: true,
      withdrawn: [],
      packages: [
        { package: "cve-db", title: "CVE database", version: "2026.11.13.1", sequence: 413, outcome: "installed", code: "", message: "", unused: [] },
        { package: "taxonomy", title: "taxonomy", version: "2026.11.01.1", sequence: 3, outcome: "refused", code: "unsupported", message: "This RiftScope does not read the taxonomy package yet; what it covers is built in", unused: [] },
      ],
    };
    let refuse = true;
    const calls = stubApi((method, path) => {
      if (path === "/system/offline") return { ...STATUS, air_gapped: false, online_updates: true, license: STANDARD };
      if (path === "/system/bundles") return [];
      if (path === "/system/definitions" && method === "GET") return [];
      if (path === "/system/entitlements") return entitlements("standard");
      if (method === "POST" && path === "/system/definitions/check") {
        if (refuse) return apiError(502, "The vendor's server could not be reached (ConnectError).");
        return check;
      }
      return undefined;
    });
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    // The page says what a check sends before anyone presses it.
    expect(await screen.findByText(/only when an administrator asks/)).toBeInTheDocument();
    const packages = await panel("Definition packages");
    const toasts = toastStore.getSnapshot().length;
    await userEvent.click(await packages.findByRole("button", { name: "Check for updates" }));
    await waitFor(() =>
      expect(toastStore.getSnapshot().slice(toasts)).toEqual([
        expect.objectContaining({ title: "Check failed", tone: "error" }),
      ]),
    );

    refuse = false;
    await userEvent.click(packages.getByRole("button", { name: "Check for updates" }));
    expect(await packages.findByText("cve-db 2026.11.13.1")).toBeInTheDocument();
    expect(packages.getByText(/Last check/)).toHaveTextContent("stable channel of RS-3F2A9C1B7D4E");
    expect(packages.getByText(/does not read the taxonomy package yet/)).toBeInTheDocument();
    // A package this RiftScope does not read is no failure of the check.
    expect(toastStore.getSnapshot().at(-1)).toEqual(expect.objectContaining({ title: "1 package installed", tone: "success" }));
    expect(calls.filter((c) => c === "POST /system/definitions/check")).toHaveLength(2);
  });

  it("says what the last check did, and switches automatic on only after saying what it sends", async () => {
    let updates: UpdateStatus = {
      ...UPDATES,
      last_check_at: "2026-11-13T02:00:00Z",
      last_trigger: "manual",
      last_outcome: "failed",
      last_error: "The vendor's server could not be reached (ConnectError).",
      last_success_at: "2026-11-12T20:00:00Z",
    };
    const sent: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/system/offline") return { ...ONLINE, update_mode: updates.mode };
      if (path === "/system/bundles" || path === "/system/definitions") return [];
      if (path === "/system/entitlements") return entitlements("standard");
      if (path === "/system/definitions/updates" && method === "GET") return updates;
      if (path === "/system/definitions/updates" && method === "PUT") {
        sent.push(body);
        const asked = body as { mode: UpdateStatus["mode"]; interval_hours: number };
        updates = {
          ...updates,
          mode: asked.mode,
          configured_mode: asked.mode,
          interval_hours: asked.interval_hours,
          changed_by: "admin@example.test",
          next_check_at: asked.mode === "automatic" ? "2026-11-13T08:00:00Z" : null,
        };
        return updates;
      }
      return undefined;
    });
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    const packages = await panel("Definition packages");
    // Manual is what a new install does, and the page says so.
    expect(await packages.findByRole("radio", { name: "Manual" })).toBeChecked();
    expect(screen.getByText("RiftScope contacts the vendor's Update Server only when an administrator asks.")).toBeInTheDocument();
    expect(await tipText("About Licensing & Offline")).toMatch(/only when an administrator asks, to activate the license or check/);
    // A check nobody is looking at any more still says how it ended.
    expect(packages.getByText(/Last checked/)).toHaveTextContent(
      `Last checked ${dateTime("2026-11-13T02:00:00Z")} by an administrator · Update failed: The vendor's server could not be reached`,
    );
    expect(packages.getByText(/Last successful check/)).toHaveTextContent(dateTime("2026-11-12T20:00:00Z"));
    expect(packages.queryByText(/Next check/)).not.toBeInTheDocument();

    // Automatic is not switched on by one click: the dialog says what will be sent, and when.
    await userEvent.click(packages.getByRole("radio", { name: "Automatic" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Switch on automatic updates?" }));
    expect(dialog.getByText(/about every 6 hours without anyone pressing a button/)).toBeInTheDocument();
    expect(dialog.getByText(/the installed definition versions/)).toHaveTextContent(/never targets, scans or findings/);
    expect(sent).toEqual([]);
    await userEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(sent).toEqual([]);
    expect(packages.getByRole("radio", { name: "Manual" })).toBeChecked();

    await userEvent.click(packages.getByRole("radio", { name: "Automatic" }));
    await userEvent.click(await screen.findByRole("button", { name: "Switch on" }));
    await waitFor(() => expect(packages.getByRole("radio", { name: "Automatic" })).toBeChecked());
    expect(sent).toEqual([{ mode: "automatic", interval_hours: 6 }]);
    expect(toastStore.getSnapshot().at(-1)).toEqual(
      expect.objectContaining({ title: "Automatic updates are on", tone: "success" }),
    );
    // The page no longer says "only when an administrator asks": that would not be true.
    expect(
      await screen.findByText("Automatic updates: RiftScope asks the vendor's Update Server for definitions about every 6 hours."),
    ).toBeInTheDocument();
    expect(screen.queryByText(/only when an administrator asks/)).not.toBeInTheDocument();
    const statement = await tipText("About Licensing & Offline");
    expect(statement).toMatch(/An administrator switched on automatic updates/);
    expect(statement).toMatch(/about every 6 hours with nobody asking/);
    expect(statement).not.toMatch(/only when an administrator asks, to activate the license or check/);
    expect(packages.getByText(/Next check/)).toHaveTextContent(dateTime("2026-11-13T08:00:00Z"));

    // The interval is a second choice, there once the mode is automatic.
    await userEvent.click(packages.getByRole("radio", { name: "12 h" }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]).toEqual({ mode: "automatic", interval_hours: 12 });
    await waitFor(() =>
      expect(
        screen.getByText("Automatic updates: RiftScope asks the vendor's Update Server for definitions about every 12 hours."),
      ).toBeInTheDocument(),
    );
    expect(await tipText("About Licensing & Offline")).toMatch(/about every 12 hours with nobody asking/);

    // Switching it off takes one click, and takes the button with it.
    expect(packages.getByRole("button", { name: "Check for updates" })).toBeInTheDocument();
    await userEvent.click(packages.getByRole("radio", { name: "Off" }));
    await waitFor(() => expect(sent).toHaveLength(3));
    expect(sent[2]).toEqual({ mode: "off", interval_hours: 12 });
    await waitFor(() => expect(packages.queryByRole("button", { name: "Check for updates" })).not.toBeInTheDocument());
    expect(screen.getByText("Update checks are off: definitions arrive as signed bundles.")).toBeInTheDocument();
    expect(await tipText("About Licensing & Offline")).toMatch(/Checking the vendor's Update Server for definitions is switched off/);
    expect(packages.queryByText(/Next check/)).not.toBeInTheDocument();
    expect(calls).not.toContain("POST /system/definitions/check");
  });

  it("shows an automatic check's result per package, and that failures space the checks out", async () => {
    stubApi((_method, path) => {
      if (path === "/system/offline") return { ...ONLINE, update_mode: "automatic" };
      if (path === "/system/bundles" || path === "/system/definitions") return [];
      if (path === "/system/entitlements") return entitlements("standard");
      if (path === "/system/definitions/updates") {
        return {
          ...UPDATES,
          mode: "automatic",
          configured_mode: "automatic",
          next_check_at: "2026-11-13T10:20:00Z",
          overdue: true,
          failures: 2,
          last_check_at: "2026-11-13T10:00:00Z",
          last_trigger: "automatic",
          last_outcome: "partial",
          last_success_at: "2026-11-13T10:00:00Z",
          last_summary: { offered: 2, installed: 1, refused: 1, withdrawn: 0, channel: "stable" },
          packages: [
            {
              package: "cve-db",
              title: "CVE database",
              last_check_at: "2026-11-13T10:00:00Z",
              last_success_at: "2026-11-13T10:00:00Z",
              last_error_at: null,
              last_error_code: "",
              last_error: "",
              offered_version: "2026.11.13.1",
              update_available: false,
            },
            {
              package: "web-rules",
              title: "Web rules",
              last_check_at: "2026-11-13T10:00:00Z",
              last_success_at: "2026-11-12T04:00:00Z",
              last_error_at: "2026-11-13T10:00:00Z",
              last_error_code: "hash",
              last_error: "The download is not the file the catalog lists",
              offered_version: "2026.11.13.2",
              update_available: true,
            },
          ],
        } satisfies UpdateStatus;
      }
      return undefined;
    });
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });

    const packages = await panel("Definition packages");
    expect(await packages.findByText(/Last checked/)).toHaveTextContent(
      `Last checked ${dateTime("2026-11-13T10:00:00Z")} automatically · 1 package installed, 1 package refused`,
    );
    expect(packages.getByText(/Next check/)).toHaveTextContent(
      `Next check ${dateTime("2026-11-13T10:20:00Z")} · 2 automatic checks failed in a row, so the next one waits longer`,
    );
    // Nobody took the due check: the page says which process should have.
    expect(packages.getByText(/That check is overdue/)).toHaveTextContent(/The process that runs scans makes it/);
    const cve = within(packages.getByText("CVE database").closest("li")!);
    expect(cve.getByText(/last success/)).toHaveTextContent(`last success ${dateTime("2026-11-13T10:00:00Z")}`);
    expect(cve.queryByText("refused")).not.toBeInTheDocument();
    const web = within(packages.getByText("Web rules").closest("li")!);
    expect(web.getByText(/last success/)).toHaveTextContent(`last success ${dateTime("2026-11-12T04:00:00Z")}`);
    expect(web.getByText(/The download is not the file the catalog lists/)).toBeInTheDocument();
    expect(web.getByText(/is offered and not installed/)).toHaveTextContent("2026.11.13.2");
    expect(packages.getByRole("radio", { name: "6 h" })).toBeChecked();
    expect(packages.getByRole("button", { name: "Check for updates" })).toBeEnabled();
  });

  it("does not offer a check on an air-gapped install", async () => {
    stubApi((_method, path) => {
      if (path === "/system/offline") return { ...STATUS, license: STANDARD };
      if (path === "/system/bundles" || path === "/system/definitions") return [];
      if (path === "/system/entitlements") return entitlements("standard");
      return undefined;
    });
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    await screen.findByRole("button", { name: "Import bundle" });
    expect(screen.queryByRole("button", { name: "Check for updates" })).not.toBeInTheDocument();
    expect(screen.getByText(/RiftScope never phones home/)).toBeInTheDocument();
    // Nor a way to switch one on: there is nothing to choose.
    expect(screen.queryByRole("radio", { name: "Automatic" })).not.toBeInTheDocument();
  });
});
