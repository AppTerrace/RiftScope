/* What a login carries beside its method, in the target's sign-in panel: a
   client certificate, a signing rule, a refresh address, Digest, and a code
   a person types. A stored secret is never shown and is kept by leaving its
   field empty; what explains a setting is behind its tip. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { TargetAuth } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { TargetAuthPanel } from "./TargetAuthPanel";

const TARGET = {
  id: "t1",
  project_id: "p1",
  hostname: "shop.example.test",
  base_url: "https://shop.example.test",
  actionable: true,
} as TargetRow;

function renderPanel(stored: TargetAuth) {
  const saved: unknown[] = [];
  stubApi((method, path, body) => {
    if (path === "/targets/t1/identities") return [];
    if (method === "PUT" && path === "/targets/t1/auth") {
      saved.push(body);
      return stored;
    }
    if (path === "/targets/t1/auth") return stored;
    return undefined;
  });
  renderApp(<TargetAuthPanel target={TARGET} />, { permissions: ["targets:manage", "scans:run"] });
  return saved;
}

const choose = async (field: string, option: string) => {
  await userEvent.click(await screen.findByRole("combobox", { name: field }));
  await userEvent.click(await screen.findByRole("option", { name: new RegExp(`^${option}`) }));
};
const save = () => userEvent.click(screen.getByRole("button", { name: "Save" }));
const pem = (name: string, text: string) => new File([text], name, { type: "application/x-pem-file" });

const HEADER: TargetAuth = { kind: "header", config: { header_name: "Authorization" }, secret_set: true, updated_at: null };

describe("TargetAuthPanel — what a login carries", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("saves HTTP Digest as a user name and a password", async () => {
    const saved = renderPanel({ kind: "none", config: {}, secret_set: false, updated_at: null });
    await choose("Method", "HTTP Digest");
    await userEvent.type(screen.getByLabelText("User name"), "mira");
    await userEvent.type(screen.getByLabelText("Password"), "s3cret");
    await save();
    expect(saved).toEqual([{ kind: "digest", username: "mira", secret: "s3cret" }]);
  });

  it("describes a stored certificate and keeps it when no new files are chosen", async () => {
    const saved = renderPanel({
      ...HEADER,
      config: {
        header_name: "Authorization",
        client_certificate: { subject: "CN=mira", not_after: "2027-03-01T00:00:00+00:00", sha256: "ab" },
      },
    });
    expect(await screen.findByText(/Stored: CN=mira/)).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Client certificate (mutual TLS)" })).toBeChecked();
    // What it is and who is not given it is behind the tip, not on the page.
    expect(screen.queryByText(/Nuclei and ZAP cannot be given a certificate/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Client certificate (mutual TLS)" }));
    expect(await screen.findByText(/Nuclei and ZAP cannot be given a certificate/)).toBeInTheDocument();
    // An edit of something else: the certificate is kept by sending nothing of it.
    await userEvent.type(screen.getByLabelText("Logged-in check URL"), "https://shop.example.test/me");
    await save();
    expect(saved[0]).toMatchObject({ kind: "header", client_certificate: {} });
    // Switched off: the login has none any more.
    await userEvent.click(screen.getByRole("switch", { name: "Client certificate (mutual TLS)" }));
    await save();
    expect(saved[1]).not.toHaveProperty("client_certificate");
  });

  it("asks for both files of a new certificate before it can be saved", async () => {
    const saved = renderPanel({ kind: "none", config: {}, secret_set: false, updated_at: null });
    await choose("Method", "Client certificate only");
    // A certificate alone has no password field, and its switch is not offered: it is the method.
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Client certificate (mutual TLS)" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByText("Choose the certificate and its key")).toBeInTheDocument();
    await userEvent.upload(screen.getByLabelText("Certificate"), pem("client.pem", "-----BEGIN CERTIFICATE-----\nAAA"));
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    await userEvent.upload(screen.getByLabelText("Private key"), pem("client.key", "-----BEGIN PRIVATE KEY-----\nBBB"));
    await userEvent.type(screen.getByLabelText("Key passphrase"), "open-sesame");
    await save();
    expect(saved).toEqual([
      {
        kind: "certificate",
        client_certificate: {
          certificate: "-----BEGIN CERTIFICATE-----\nAAA",
          key: "-----BEGIN PRIVATE KEY-----\nBBB",
          passphrase: "open-sesame",
        },
      },
    ]);
    // The key is on no part of the page.
    expect(document.body.textContent).not.toContain("BBB");
  });

  it("builds a signing rule from the parts in the order they were chosen", async () => {
    const saved = renderPanel(HEADER);
    await userEvent.click(await screen.findByRole("switch", { name: "Sign every request" }));
    const parts = within(screen.getByRole("group", { name: "Signed parts" }));
    // Starts with method, path, timestamp; the body hash is added and the path taken out.
    await userEvent.click(parts.getByRole("button", { name: /Body hash/ }));
    await userEvent.click(parts.getByRole("button", { name: /Path/ }));
    expect(screen.getByText("Method → Timestamp → Body hash")).toBeInTheDocument();
    // No secret yet: it cannot be saved, and says why.
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByText("Enter the signing secret")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Signing secret"), "k9-signing-secret");
    await choose("Written as", "Base64");
    await save();
    expect(saved[0]).toMatchObject({
      kind: "header",
      signing: {
        algorithm: "hmac-sha256",
        parts: ["method", "timestamp", "body_hash"],
        separator: "newline",
        header: "X-Signature",
        encoding: "base64",
        timestamp_header: "X-Timestamp",
        nonce_header: "", // the nonce is not signed: no header is sent for it
        secret: "k9-signing-secret",
      },
    });
  });

  it("keeps a stored signing secret and a stored refresh token by sending neither", async () => {
    const saved = renderPanel({
      ...HEADER,
      config: {
        header_name: "Authorization",
        signing: { algorithm: "hmac-sha512", parts: ["method", "path"], separator: "pipe", header: "X-Sig" },
        refresh_url: "https://shop.example.test/oauth/token",
        refresh_fields: { client_id: "web" },
        refresh_token_set: true,
      },
    });
    expect(await screen.findByLabelText("Signature header")).toHaveValue("X-Sig");
    expect(screen.getByLabelText("Refresh address")).toHaveValue("https://shop.example.test/oauth/token");
    await userEvent.clear(screen.getByLabelText("Signature header"));
    await userEvent.type(screen.getByLabelText("Signature header"), "X-Signature");
    await save();
    const body = saved[0] as { signing: Record<string, unknown>; refresh_fields: unknown };
    expect(body.signing).toMatchObject({ algorithm: "hmac-sha512", parts: ["method", "path"], header: "X-Signature" });
    expect(body.signing).not.toHaveProperty("secret");
    expect(body).not.toHaveProperty("refresh_token");
    expect(body.refresh_fields).toEqual({ client_id: "web" });
  });

  it("needs the refresh token of a pasted header, and offers no refresh where there is no token", async () => {
    const saved = renderPanel(HEADER);
    await userEvent.click(await screen.findByRole("switch", { name: "Renew the token with a refresh token" }));
    await userEvent.type(screen.getByLabelText("Refresh address"), "https://shop.example.test/oauth/token");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByText("Enter the refresh token")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Refresh token"), "rt-abcdef123456");
    await save();
    expect(saved[0]).toMatchObject({
      refresh_url: "https://shop.example.test/oauth/token",
      refresh_format: "form",
      refresh_field: "refresh_token",
      refresh_token: "rt-abcdef123456",
    });
    // A cookie has no token to renew.
    await choose("Method", "Session cookie");
    expect(screen.queryByRole("switch", { name: "Renew the token with a refresh token" })).not.toBeInTheDocument();
  });

  it("lets a login's code come from a person, and then asks for no secret", async () => {
    const saved = renderPanel({
      kind: "form",
      config: { login_url: "https://shop.example.test/login", username: "mira", totp_field: "otp" },
      secret_set: true,
      updated_at: null,
    });
    expect(await screen.findByLabelText("Authenticator secret")).toBeInTheDocument();
    await choose("The code comes from", "A person");
    expect(screen.queryByLabelText("Authenticator secret")).not.toBeInTheDocument();
    // A warning, on the page: such a scan cannot run unattended.
    expect(screen.getByText("A scan of this target waits for a person each time it signs in.")).toBeInTheDocument();
    await save();
    expect(saved[0]).toMatchObject({ kind: "form", totp_field: "otp", code_source: "person" });
    expect(saved[0]).not.toHaveProperty("totp_secret");
  });

  it("offers the same for a browser login", async () => {
    const saved = renderPanel({
      kind: "browser",
      config: { login_url: "https://shop.example.test/login", username: "mira" },
      secret_set: true,
      updated_at: null,
    });
    await userEvent.click(await screen.findByRole("switch", { name: "The login asks for a one-time code" }));
    await choose("The code comes from", "A person");
    await save();
    expect(saved[0]).toMatchObject({ kind: "browser", totp_field: "code", code_source: "person" });
  });

  it("adds nothing to a login that carries none of it", async () => {
    const saved = renderPanel({ kind: "cookie", config: {}, secret_set: true, updated_at: null });
    await userEvent.type(await screen.findByLabelText("Cookie value"), "sid=fresh");
    await save();
    expect(saved).toEqual([{ kind: "cookie", secret: "sid=fresh" }]);
  });
});
