import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { PlanNotes } from "./PlanNotes";

const NOTES = [
  "Full profile — report all severities",
  "Non-destructive: GET/HEAD/OPTIONS only, all traffic scope-enforced",
  "Crawl: each page is also rendered in a browser (Chromium), so that links and requests a page only makes from its scripts are found. The browser sends nothing by itself.",
  "Access matrix and session handling not included: this target has no login, so there is no account to ask as",
  "GraphQL MUTATIONS ARE SENT, each by name as listed here and no other",
];

describe("PlanNotes", () => {
  it("shows each note as a topic and a sentence, with the rest a click away", async () => {
    render(<PlanNotes notes={NOTES} />);
    const list = screen.getByRole("list", { name: "Plan notes" });
    expect(within(list).getByText("Full profile")).toBeInTheDocument();
    expect(within(list).getByText("Report all severities")).toBeInTheDocument();
    expect(within(list).getByText("Crawl")).toBeInTheDocument();
    expect(
      within(list).getByText(/^Each page is also rendered in a browser \(Chromium\), so that links/),
    ).toBeInTheDocument();
    expect(within(list).queryByText("The browser sends nothing by itself.")).not.toBeInTheDocument();
    await userEvent.click(within(list).getByRole("button", { name: "More" }));
    expect(within(list).getByText("The browser sends nothing by itself.")).toBeInTheDocument();
    expect(within(list).getByRole("button", { name: "Less" })).toHaveAttribute("aria-expanded", "true");
  });

  it("puts what changes the target first, and what is left out last and apart", async () => {
    render(<PlanNotes notes={NOTES} />);
    const items = within(screen.getByRole("list", { name: "Plan notes" })).getAllByRole("listitem");
    expect(items[0]).toHaveTextContent("GraphQL MUTATIONS ARE SENT");
    expect(items).toHaveLength(4);
    expect(screen.queryByRole("list", { name: "Left out of this plan" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Show all 5 notes" }));
    const leftOut = screen.getByRole("list", { name: "Left out of this plan" });
    expect(leftOut).toHaveTextContent(
      "Access matrix and session handling: This target has no login, so there is no account to ask as",
    );
  });

  it("shows the first notes, and the rest when asked; never hides a warning", async () => {
    const many = [...Array.from({ length: 8 }, (_, i) => `Note ${i}: says ${i}`), "DESTRUCTIVE: attacks are sent"];
    render(<PlanNotes notes={many} first={3} />);
    const list = () => within(screen.getByRole("list", { name: "Plan notes" })).getAllByRole("listitem");
    expect(list()).toHaveLength(3);
    expect(list()[0]).toHaveTextContent("DESTRUCTIVE");
    await userEvent.click(screen.getByRole("button", { name: "Show all 9 notes" }));
    expect(list()).toHaveLength(9);
  });
});
