import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import { apiError, renderApp, stubApi } from "@/test/harness";
import type { ReportIdentity } from "./content";
import { ReportIdentityPage } from "./ReportIdentityPage";

const UNSET: ReportIdentity = {
  firm_name: "",
  license_name: "Halcyon Pentest Ltd",
  contact_line: "",
  confidentiality: { en: "", id: "" },
  cover_text: { en: "", id: "" },
  signatories: [],
  has_logo: false,
  logo_content_type: "",
  require_separate_releaser: false,
  updated_at: null,
  updated_by_name: "",
};

function serve(identity: ReportIdentity = UNSET, logo: unknown = { ...identity, has_logo: true, updated_at: "2026-11-27T10:00:00Z" }) {
  const sent: { method: string; path: string; body: unknown }[] = [];
  stubApi((method, path, body) => {
    if (method === "GET" && path === "/system/report-identity") return identity;
    sent.push({ method, path, body });
    if (path === "/system/report-identity/logo") return method === "DELETE" ? { ...identity, has_logo: false } : logo;
    if (method === "PUT") return { ...identity, ...(body as object), updated_at: "2026-11-27T10:00:00Z", updated_by_name: "Admin" };
    return undefined;
  });
  return sent;
}

describe("ReportIdentityPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says what a report carries while nothing is set, and keeps the explanations behind tips", async () => {
    serve();
    renderApp(<ReportIdentityPage />, { permissions: ["system:manage"] });
    const name = await screen.findByRole("textbox", { name: "Firm name" });
    expect(name).toHaveValue("");
    // The name falls back to the license's, and the marking to the built-in word.
    expect(screen.getByText("Empty: Halcyon Pentest Ltd, from the license")).toBeInTheDocument();
    expect(screen.getByText("Empty: CONFIDENTIAL")).toBeInTheDocument();
    expect(screen.getByText("Empty: RAHASIA")).toBeInTheDocument();
    expect(screen.getByText("No logo")).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Another person releases" })).not.toBeChecked();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    for (const tip of ["About Report identity", "About Firm name", "About signatories", "About releasing by another person", "About Logo"]) {
      expect(screen.getByRole("button", { name: tip })).toBeInTheDocument();
    }
    expect(screen.queryByText(/second pair of eyes/)).not.toBeInTheDocument();
  });

  it("saves the firm's name, marking, signatories and the release rule in one request", async () => {
    const sent = serve();
    renderApp(<ReportIdentityPage />, { permissions: ["system:manage"] });
    await userEvent.type(await screen.findByRole("textbox", { name: "Firm name" }), "Northwind Security");
    await userEvent.type(screen.getByRole("textbox", { name: "Confidentiality marking · Indonesian" }), "SANGAT RAHASIA");
    await userEvent.type(screen.getByRole("textbox", { name: "Cover text · English" }), "Prepared under the MSA.");

    const signatories = within(screen.getByRole("group", { name: "Signatories" }));
    await userEvent.click(signatories.getByRole("button", { name: "Add a signatory" }));
    // A signatory has a name before the form can be saved.
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    await userEvent.type(signatories.getByRole("textbox", { name: "Name of signatory 1" }), "Sari Wijaya");
    await userEvent.type(signatories.getByRole("textbox", { name: "Title of signatory 1" }), "Director");
    await userEvent.click(screen.getByRole("switch", { name: "Another person releases" }));

    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({
      method: "PUT",
      path: "/system/report-identity",
      body: {
        firm_name: "Northwind Security",
        contact_line: "",
        confidentiality: { en: "", id: "SANGAT RAHASIA" },
        cover_text: { en: "Prepared under the MSA.", id: "" },
        signatories: [{ name: "Sari Wijaya", title: "Director" }],
        require_separate_releaser: true,
      },
    });
    expect(await screen.findByText(/^Saved .* · Admin$/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("offers at most four signatories, and removes one", async () => {
    const four = [1, 2, 3, 4].map((n) => ({ name: `Person ${n}`, title: "" }));
    serve({ ...UNSET, signatories: four });
    renderApp(<ReportIdentityPage />, { permissions: ["system:manage"] });
    const signatories = within(await screen.findByRole("group", { name: "Signatories" }));
    expect(signatories.queryByRole("button", { name: "Add a signatory" })).not.toBeInTheDocument();
    await userEvent.click(signatories.getByRole("button", { name: "Remove signatory 2" }));
    expect(signatories.getByRole("textbox", { name: "Name of signatory 2" })).toHaveValue("Person 3");
    expect(signatories.getByRole("button", { name: "Add a signatory" })).toBeInTheDocument();
  });

  it("uploads a logo as a file, shows it, and says why one was refused", async () => {
    const sent = serve();
    const page = renderApp(<ReportIdentityPage />, { permissions: ["system:manage"] });
    const file = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], "logo.png", { type: "image/png" });
    await userEvent.upload(await screen.findByLabelText("Logo file"), file);
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ method: "PUT", path: "/system/report-identity/logo" });
    expect((sent[0]!.body as FormData).get("file")).toBeInstanceOf(File);
    const shown = await screen.findByRole("img", { name: "The firm's logo" });
    expect(shown.getAttribute("src")).toMatch(/^\/api\/system\/report-identity\/logo\?v=/);
    expect(screen.getByRole("button", { name: "Remove" })).toBeInTheDocument();
    page.unmount();

    serve(UNSET, apiError(422, "The logo must be a PNG or JPEG image"));
    renderApp(<ReportIdentityPage />, { permissions: ["system:manage"] });
    const svg = new File(["<svg/>"], "logo.png", { type: "image/png" });
    await userEvent.upload(await screen.findByLabelText("Logo file"), svg);
    await vi.waitFor(() =>
      expect(toastStore.getSnapshot()).toContainEqual(
        expect.objectContaining({ title: "Couldn't save the logo", description: "The logo must be a PNG or JPEG image" }),
      ),
    );
    expect(screen.getByText("No logo")).toBeInTheDocument();
  });
});
