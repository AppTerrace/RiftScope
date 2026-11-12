import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Project } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { ProjectsPage } from "./ProjectsPage";

const ZONE = "(GMT[+-][\\d:]+|[A-Z]{3,5})";

describe("ProjectsPage · the authorization window", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says which time zone the window is entered in, and sends the same instant", async () => {
    const sent: Partial<Project>[] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/projects") {
        sent.push(body as Partial<Project>);
        return { id: "p9", name: "Q1", ...(body as object) };
      }
      if (path === "/organizations") return [{ id: "o1", name: "Acme", notes: "" }];
      return [];
    });
    renderApp(<ProjectsPage />, { permissions: ["projects:read", "projects:manage"] });
    await userEvent.click(await screen.findByRole("button", { name: "New project" }));
    const dialog = await screen.findByRole("dialog");
    const opens = within(dialog).getByLabelText(new RegExp(`^Window opens \\(${ZONE}\\)$`));
    const closes = within(dialog).getByLabelText(new RegExp(`^Window closes \\(${ZONE}\\)$`));

    // What goes to the server is unchanged: the entered local time, as an instant.
    await userEvent.click(within(dialog).getByRole("combobox", { name: /Organization/ }));
    await userEvent.click(await screen.findByRole("option", { name: "Acme" }));
    await userEvent.type(within(dialog).getByLabelText("Name"), "Q1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create project" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]!.window_start).toBe(new Date((opens as HTMLInputElement).value).toISOString());
    expect(sent[0]!.window_end).toBe(new Date((closes as HTMLInputElement).value).toISOString());
  });
});
