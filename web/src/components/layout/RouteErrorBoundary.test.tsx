import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { RouteErrorBoundary } from "./RouteErrorBoundary";

function Broken(): never {
  throw new Error("Cannot read properties of undefined (reading 'label')");
}

let overviewBroken = false;
function Overview() {
  if (overviewBroken) throw new Error("Overview failed");
  return <p>Overview page</p>;
}

/** The shell in miniature: chrome that must survive, and the routed page inside the boundary. */
function renderShell(url: string) {
  render(
    <MemoryRouter initialEntries={[url]}>
      <nav>
        <Link to="/findings">Findings</Link>
      </nav>
      <RouteErrorBoundary>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/findings" element={<p>Findings page</p>} />
          <Route path="/broken" element={<Broken />} />
        </Routes>
      </RouteErrorBoundary>
    </MemoryRouter>,
  );
}

describe("RouteErrorBoundary", () => {
  beforeEach(() => {
    overviewBroken = false;
    // React reports the caught error on the console; that is expected here.
    vi.spyOn(console, "error").mockImplementation(() => {});
  });
  afterEach(() => vi.restoreAllMocks());

  it("replaces a page that fails to render with a message and a way out, keeping the shell", () => {
    renderShell("/broken");
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("This page couldn't be shown");
    expect(alert).toHaveTextContent("Cannot read properties of undefined");
    expect(screen.getByRole("button", { name: "Reload" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Findings" })).toBeInTheDocument();
  });

  it("goes back to the overview", async () => {
    renderShell("/broken");
    await userEvent.click(screen.getByRole("link", { name: "Back to overview" }));
    expect(await screen.findByText("Overview page")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("clears itself when the route changes", async () => {
    renderShell("/broken");
    await userEvent.click(screen.getByRole("link", { name: "Findings" }));
    expect(await screen.findByText("Findings page")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("tries the overview again when that is the page that failed", async () => {
    overviewBroken = true;
    renderShell("/");
    expect(screen.getByRole("alert")).toHaveTextContent("Overview failed");
    overviewBroken = false;
    await userEvent.click(screen.getByRole("link", { name: "Back to overview" }));
    expect(await screen.findByText("Overview page")).toBeInTheDocument();
  });
});
