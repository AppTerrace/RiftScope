import { fireEvent, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { Link, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { renderApp } from "@/test/harness";
import { useUnsavedChanges } from "./useUnsavedChanges";

function Address() {
  const { pathname, search } = useLocation();
  return <output aria-label="Address">{pathname + search}</output>;
}

/** A page with a form: typing makes it unsaved, Save and Discard clear it. */
function Form({ onSave = () => {}, savable = true }: { onSave?: () => void; savable?: boolean }) {
  const [text, setText] = useState("");
  const navigate = useNavigate();
  useUnsavedChanges({
    dirty: text !== "",
    what: "the scan settings",
    onSave: savable
      ? () => {
          onSave();
          setText("");
        }
      : undefined,
    onDiscard: () => setText(""),
  });
  return (
    <>
      <input aria-label="Rate" value={text} onChange={(e) => setText(e.target.value)} />
      <Link to="/elsewhere">Elsewhere</Link>
      <Link to="/form?tab=other">Another tab</Link>
      <Link to="/form?q=1">Same tab, filtered</Link>
      <button type="button" onClick={() => navigate("/elsewhere")}>
        Jump
      </button>
    </>
  );
}

function open(form = <Form />) {
  renderApp(
    <>
      <Routes>
        <Route path="/form" element={form} />
        <Route path="/elsewhere" element={<p>Another page</p>} />
      </Routes>
      <Address />
    </>,
    { url: "/form" },
  );
}
const address = () => screen.getByRole("status", { name: "Address", hidden: true }).textContent;

/** A phone: the screen the Save bar is for. */
function onSmallScreen() {
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: query === "(max-width: 767px)",
    addEventListener: () => {},
    removeEventListener: () => {},
  }));
}

afterEach(() => vi.unstubAllGlobals());

describe("unsaved changes on a page", () => {
  it("lets a clean page be left without a question", async () => {
    open();
    await userEvent.click(screen.getByRole("link", { name: "Elsewhere" }));
    expect(address()).toBe("/elsewhere");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("asks before a link leaves unsaved work, and stays by default", async () => {
    open();
    await userEvent.type(screen.getByLabelText("Rate"), "4");
    await userEvent.click(screen.getByRole("link", { name: "Elsewhere" }));
    const ask = within(await screen.findByRole("dialog", { name: "Leave without saving?" }));
    expect(ask.getByText("Your changes to the scan settings are not saved.")).toBeInTheDocument();
    expect(address()).toBe("/form");
    // The safe answer has the keyboard.
    expect(ask.getByRole("button", { name: "Stay" })).toHaveFocus();
    await userEvent.click(ask.getByRole("button", { name: "Stay" }));
    expect(address()).toBe("/form");
    expect(screen.getByLabelText("Rate")).toHaveValue("4");
  });

  it("leaves when that is the answer, and asks about a move made in code as well", async () => {
    open();
    await userEvent.type(screen.getByLabelText("Rate"), "4");
    await userEvent.click(screen.getByRole("button", { name: "Jump" }));
    await userEvent.click(await screen.findByRole("button", { name: "Leave without saving" }));
    expect(address()).toBe("/elsewhere");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("asks before another tab of the page, which unmounts the form, but not for a filter of this one", async () => {
    open();
    await userEvent.type(screen.getByLabelText("Rate"), "4");
    await userEvent.click(screen.getByRole("link", { name: "Same tab, filtered" }));
    expect(address()).toBe("/form?q=1");
    await userEvent.click(screen.getByRole("link", { name: "Another tab" }));
    expect(await screen.findByRole("dialog", { name: "Leave without saving?" })).toBeInTheDocument();
    expect(address()).toBe("/form?q=1");
  });

  it("asks through the browser when the tab is closed or reloaded with unsaved work", async () => {
    open();
    const clean = new Event("beforeunload", { cancelable: true });
    fireEvent(window, clean);
    expect(clean.defaultPrevented).toBe(false);
    await userEvent.type(screen.getByLabelText("Rate"), "4");
    const unsaved = new Event("beforeunload", { cancelable: true });
    fireEvent(window, unsaved);
    expect(unsaved.defaultPrevented).toBe(true);
  });

  it("has no bar on a wide screen, where the form's own Save is in view", async () => {
    open();
    await userEvent.type(screen.getByLabelText("Rate"), "4");
    expect(screen.queryByRole("region", { name: "Unsaved changes" })).not.toBeInTheDocument();
  });

  it("offers Save and Discard in a bar on a small screen, while one press can save", async () => {
    onSmallScreen();
    const onSave = vi.fn();
    open(<Form onSave={onSave} />);
    expect(screen.queryByRole("region", { name: "Unsaved changes" })).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Rate"), "4");
    const bar = within(screen.getByRole("region", { name: "Unsaved changes" }));
    expect(bar.getByText("Not saved: the scan settings")).toBeInTheDocument();
    expect(document.documentElement).toHaveAttribute("data-unsaved-bar");
    await userEvent.click(bar.getByRole("button", { name: "Save" }));
    expect(onSave).toHaveBeenCalledOnce();
    expect(screen.queryByRole("region", { name: "Unsaved changes" })).not.toBeInTheDocument();
    expect(document.documentElement).not.toHaveAttribute("data-unsaved-bar");

    await userEvent.type(screen.getByLabelText("Rate"), "5");
    await userEvent.click(screen.getByRole("button", { name: "Discard" }));
    expect(screen.getByLabelText("Rate")).toHaveValue("");
  });

  it("offers no Save in the bar for a form that cannot be saved as it stands", async () => {
    onSmallScreen();
    open(<Form savable={false} />);
    await userEvent.type(screen.getByLabelText("Rate"), "4");
    expect(screen.queryByRole("region", { name: "Unsaved changes" })).not.toBeInTheDocument();
    // It is still asked about.
    await userEvent.click(screen.getByRole("link", { name: "Elsewhere" }));
    expect(await screen.findByRole("dialog", { name: "Leave without saving?" })).toBeInTheDocument();
  });
});
