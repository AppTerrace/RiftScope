/* The state chip: a click opens its reasons, who can lift them and the
   reader's own way to; the click stays with the chip, so a row that opens on
   a click is not opened by it. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import type { TargetRow } from "@/lib/types_ext";
import { renderApp } from "@/test/harness";
import { TargetStateChip } from "./TargetStateChip";

const UNVERIFIED = {
  id: "t1",
  project_id: "p1",
  type: "web_app",
  status: "draft",
  verification_status: "unverified",
  project_status: "active",
  window_open: true,
  actionable: false,
  gate_reasons: ["Target ownership is not verified", "Target is not marked ready"],
} as unknown as TargetRow;

function inRow(permissions: string[]) {
  const opened = vi.fn();
  renderApp(
    <table>
      <tbody>
        <tr onClick={opened}>
          <td>
            <TargetStateChip target={UNVERIFIED} />
          </td>
        </tr>
      </tbody>
    </table>,
    { permissions },
  );
  return opened;
}

describe("TargetStateChip", () => {
  it("opens its reasons and the way to lift them, never the row it sits in", async () => {
    const opened = inRow(["targets:verify"]);
    const chip = screen.getByRole("button", {
      name: "Needs verification: Target ownership is not verified Target is not marked ready",
    });
    await userEvent.click(chip);
    const why = within(screen.getByRole("dialog", { name: "Why this target cannot be scanned now" }));
    expect(why.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Target ownership is not verified",
      "Target is not marked ready",
    ]);
    expect(why.getByText("A Lead or Admin verifies it")).toBeInTheDocument();
    expect(why.getByRole("link", { name: "Verify" })).toHaveAttribute("href", "/targets/t1?tab=settings");
    await userEvent.click(why.getByText("A Lead or Admin verifies it"));
    expect(opened).not.toHaveBeenCalled();
  });

  it("tells someone who may not lift it who can", async () => {
    inRow([]);
    await userEvent.click(screen.getByRole("button", { name: /^Needs verification/ }));
    const why = within(screen.getByRole("dialog", { name: "Why this target cannot be scanned now" }));
    expect(why.getByText("A Lead or Admin verifies it")).toBeInTheDocument();
    expect(why.queryByRole("link")).not.toBeInTheDocument();
  });
});
