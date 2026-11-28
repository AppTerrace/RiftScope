import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { CatalogFunction, SpecDocumentDetail, Target } from "@/lib/types";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { SpecCatalogDialog } from "./SpecCatalogDialog";

const fn = (over: Partial<CatalogFunction>): CatalogFunction => ({
  id: "f1",
  spec_document_id: "s1",
  target_id: "t1",
  name: "Search products",
  method: "POST",
  path: "/api/search",
  params: [],
  role_required: "",
  data_sensitivity: "internal",
  business_rules: "",
  source_section: "",
  status: "approved",
  reads_only: false,
  created_at: "2026-11-26T10:00:00Z",
  ...over,
});

const spec = (functions: CatalogFunction[]): SpecDocumentDetail =>
  ({
    id: "s1",
    project_id: "p1",
    target_id: "t1",
    filename: "openapi.json",
    source_format: "openapi",
    size: 10,
    sha256: "ab".repeat(32),
    function_count: functions.length,
    approved_count: functions.length,
    approved_at: "2026-11-26T10:00:00Z",
    created_at: "2026-11-26T10:00:00Z",
    functions,
  }) as SpecDocumentDetail;

function serve(functions: CatalogFunction[]) {
  let current = functions;
  const sent: { path: string; body: unknown }[] = [];
  stubApi((method, path, body) => {
    if (path === "/system/entitlements") return entitlements("enterprise");
    if (method === "GET" && path === "/targets/t1/specs") return [spec(current)];
    if (method === "GET" && path === "/specs/s1") return spec(current);
    const one = /^\/functions\/(\w+)$/.exec(path);
    if (method === "PATCH" && one) {
      sent.push({ path, body });
      current = current.map((f) => (f.id === one[1] ? { ...f, ...(body as Partial<CatalogFunction>) } : f));
      return current.find((f) => f.id === one[1]);
    }
    return undefined;
  });
  return sent;
}

const target = { id: "t1", label: "Shop", base_url: "https://shop.example.test" } as Target;
const open = (permissions: string[]) =>
  renderApp(<SpecCatalogDialog target={target} open onOpenChange={() => {}} />, { permissions });

describe("SpecCatalogDialog · functions that only read", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lets a POST be marked as only reading, and no other method", async () => {
    const sent = serve([fn({}), fn({ id: "f2", method: "GET", path: "/api/items" }), fn({ id: "f3", method: "PUT", path: "/api/items/{id}" })]);
    open(["scans:run"]);

    const row = (await screen.findByText("/api/search")).closest("tr")!;
    const mark = within(row).getByRole("button", { name: "Only reads" });
    expect(mark).toHaveAttribute("aria-pressed", "false");
    // A GET is read as it is; a PUT changes what it names.
    for (const path of ["/api/items", "/api/items/{id}"]) {
      const other = screen.getByText(path).closest("tr")!;
      expect(within(other).queryByRole("button", { name: "Only reads" })).not.toBeInTheDocument();
    }
    // What it means is one click away, not a paragraph on the screen.
    expect(screen.queryByText(/It is your word that sending it changes nothing/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "About functions that only read" })).toBeInTheDocument();

    await userEvent.click(mark);
    await vi.waitFor(() => expect(sent).toEqual([{ path: "/functions/f1", body: { reads_only: true } }]));
    const after = (await screen.findByText("/api/search")).closest("tr")!;
    await vi.waitFor(() =>
      expect(within(after).getByRole("button", { name: "Only reads" })).toHaveAttribute("aria-pressed", "true"),
    );
  });

  it("shows the mark, and no way to change it, to someone who cannot run scans", async () => {
    serve([fn({ reads_only: true }), fn({ id: "f4", path: "/api/orders" })]);
    open([]);
    const marked = (await screen.findByText("/api/search")).closest("tr")!;
    expect(within(marked).getByText("Only reads")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Only reads" })).not.toBeInTheDocument();
    const plain = screen.getByText("/api/orders").closest("tr")!;
    expect(within(plain).queryByText("Only reads")).not.toBeInTheDocument();
  });
});

describe("SpecCatalogDialog · functions that take a prompt", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lets a function be marked as taking a prompt, but never a DELETE", async () => {
    const sent = serve([
      fn({ id: "f1", path: "/api/chat" }),
      fn({ id: "f2", method: "GET", path: "/api/ask" }),
      fn({ id: "f3", method: "DELETE", path: "/api/chats/{id}" }),
    ]);
    open(["scans:run"]);

    const row = (await screen.findByText("/api/chat")).closest("tr")!;
    const mark = within(row).getByRole("button", { name: "Takes a prompt" });
    expect(mark).toHaveAttribute("aria-pressed", "false");
    // A question may be asked by GET too; a DELETE is never sent anything.
    expect(
      within(screen.getByText("/api/ask").closest("tr")!).getByRole("button", { name: "Takes a prompt" }),
    ).toBeInTheDocument();
    expect(
      within(screen.getByText("/api/chats/{id}").closest("tr")!).queryByRole("button", { name: "Takes a prompt" }),
    ).not.toBeInTheDocument();
    // What marking it does is one click away, not a paragraph on the screen.
    expect(screen.queryByText(/three fixed instructions/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "About functions that take a prompt" })).toBeInTheDocument();

    await userEvent.click(mark);
    await vi.waitFor(() => expect(sent).toEqual([{ path: "/functions/f1", body: { takes_prompt: true } }]));
    const after = (await screen.findByText("/api/chat")).closest("tr")!;
    await vi.waitFor(() =>
      expect(within(after).getByRole("button", { name: "Takes a prompt" })).toHaveAttribute("aria-pressed", "true"),
    );
    // The other mark of the same function is its own.
    expect(within(after).getByRole("button", { name: "Only reads" })).toHaveAttribute("aria-pressed", "false");
  });

  it("shows the mark, and no way to change it, to someone who cannot run scans", async () => {
    serve([fn({ path: "/api/chat", takes_prompt: true }), fn({ id: "f4", path: "/api/orders" })]);
    open([]);
    const marked = (await screen.findByText("/api/chat")).closest("tr")!;
    expect(within(marked).getByText("Takes a prompt")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Takes a prompt" })).not.toBeInTheDocument();
    const plain = screen.getByText("/api/orders").closest("tr")!;
    expect(within(plain).queryByText("Takes a prompt")).not.toBeInTheDocument();
  });
});
