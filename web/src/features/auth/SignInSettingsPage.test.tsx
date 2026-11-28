import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { SignInSettings } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { SignInSettingsPage } from "./SignInSettingsPage";

vi.setConfig({ testTimeout: 20_000 });

const SETTINGS: SignInSettings = {
  password_login_enabled: true,
  require_second_factor: true,
  max_failed_logins: 10,
  lockout_minutes: 15,
  local_accounts: 4,
  local_accounts_with_second_factor: 3,
  oidc: {
    enabled: true,
    provider_name: "Okta",
    issuer: "https://acme.okta.com",
    callback_url: "https://riftscope.example.test/api/auth/oidc/callback",
    auto_provision: false,
    default_role: "Developer",
  },
  saml: {
    enabled: true,
    provider_name: "Entra ID",
    idp_entity_id: "https://sts.windows.net/tenant/",
    idp_sso_url: "https://login.microsoftonline.com/tenant/saml2",
    certificates: [{ subject: "CN=Microsoft Azure Federated SSO Certificate", not_after: "2029-01-01T00:00:00+00:00", sha256: "ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89" }],
    sp_entity_id: "https://riftscope.example.test/api/auth/saml/metadata",
    acs_url: "https://riftscope.example.test/api/auth/saml/acs",
    metadata_url: "https://riftscope.example.test/api/auth/saml/metadata",
    auto_provision: true,
    default_role: "Developer",
  },
  group_mapping: {
    enabled: false,
    claim: "groups",
    entries: [{ group: "rs-leads", role: "Lead", organization_id: null }],
  },
};

const ORGS = [{ id: "o1", name: "Acme Corp", notes: "", created_at: "" }];

describe("SignInSettingsPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the ways in, the second-factor rule and what the provider is given", async () => {
    stubApi((_method, path) => (path === "/sign-in/settings" ? SETTINGS : path === "/organizations" ? ORGS : undefined));
    renderApp(<SignInSettingsPage />, { permissions: ["users:manage"] });

    expect(await screen.findByText("Ways in: password, Okta, Entra ID")).toBeInTheDocument();
    expect(screen.getByText("Yes, for every account with a password")).toBeInTheDocument();
    expect(screen.getByText("3 of 4 with a password")).toBeInTheDocument();
    expect(screen.getByText("10 wrong attempts lock an account for 15 minutes")).toBeInTheDocument();
    expect(screen.getByText("Created at their first sign-in, as Developer")).toBeInTheDocument();
    expect(screen.getByText(SETTINGS.saml.acs_url)).toBeInTheDocument();
    expect(screen.getByText("CN=Microsoft Azure Federated SSO Certificate")).toBeInTheDocument();
    // How it works stays behind the tips.
    expect(screen.queryByText(/replacing a change made by hand/)).not.toBeInTheDocument();
  });

  it("saves the groups in order, with a client viewer's organization", async () => {
    const saved: unknown[] = [];
    stubApi((method, path, body) => {
      if (path === "/sign-in/settings") return SETTINGS;
      if (path === "/organizations") return ORGS;
      if (method === "PUT" && path === "/sign-in/group-mapping") {
        saved.push(body);
        return body;
      }
      return undefined;
    });
    renderApp(<SignInSettingsPage />, { permissions: ["users:manage"] });

    await userEvent.click(await screen.findByRole("switch", { name: "Roles from groups" }));
    expect(screen.getByRole("note")).toHaveTextContent("People in none of these groups cannot sign in");
    await userEvent.click(screen.getByRole("button", { name: /Add a group/ }));
    await userEvent.type(screen.getByLabelText("Group", { selector: "#group-1" }), "acme-viewers");
    await userEvent.click(screen.getByRole("combobox", { name: "Role for row 2" }));
    await userEvent.click(await screen.findByRole("option", { name: "Client viewer" }));
    await userEvent.click(screen.getByRole("combobox", { name: "Organization for row 2" }));
    await userEvent.click(await screen.findByRole("option", { name: "Acme Corp" }));
    // The viewers' row first: the first group a person is in decides.
    await userEvent.click(screen.getByRole("button", { name: "Move row 2 up" }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));

    await vi.waitFor(() =>
      expect(saved).toEqual([
        {
          enabled: true,
          claim: "groups",
          entries: [
            { group: "acme-viewers", role: "ClientViewer", organization_id: "o1" },
            { group: "rs-leads", role: "Lead", organization_id: null },
          ],
        },
      ]),
    );
  });

  it("shows why the server refused a mapping", async () => {
    stubApi((method, path) => {
      if (path === "/sign-in/settings") return SETTINGS;
      if (path === "/organizations") return ORGS;
      if (method === "PUT") return apiError(422, "Choose the organization the group 'x' may see");
      return undefined;
    });
    renderApp(<SignInSettingsPage />, { permissions: ["users:manage"] });
    const groups = await screen.findByRole("list", { name: "Groups and roles" });
    expect(within(groups).getAllByRole("listitem")).toHaveLength(1);
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Choose the organization the group 'x' may see");
  });
});
