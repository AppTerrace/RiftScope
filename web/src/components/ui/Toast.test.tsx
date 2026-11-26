import { act, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { dismissToast, toast, toastStore } from "@/lib/toast";
import { Toaster } from "./Toast";

afterEach(() => {
  for (const t of toastStore.getSnapshot()) dismissToast(t.id);
});

describe("Toaster", () => {
  it("offers a toast's link, such as the download of what was just made", () => {
    render(<Toaster />);
    act(() =>
      toast("Report generated", {
        tone: "success",
        action: { label: "Download", href: "/api/reports/r1/download", download: true },
      }),
    );
    const link = screen.getByRole("link", { name: "Download" });
    expect(link).toHaveAttribute("href", "/api/reports/r1/download");
    expect(link).toHaveAttribute("download");
  });

  it("shows no link when there is none", () => {
    render(<Toaster />);
    act(() => toast("Saved"));
    expect(screen.getByText("Saved")).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });
});
