import { render, screen } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it } from "vitest";

import { stashSsoReturn } from "@/lib/nav";
import { useSsoReturn } from "./useSsoReturn";

function Where({ userId }: { userId?: string }) {
  useSsoReturn(userId);
  const { pathname, search } = useLocation();
  return <output data-testid="where">{pathname + search}</output>;
}

const renderAt = (url: string, userId?: string) =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <Where userId={userId} />
    </MemoryRouter>,
  );

describe("useSsoReturn", () => {
  afterEach(() => sessionStorage.clear());

  it("goes on to the page that asked for the sign-in, once signed in", () => {
    stashSsoReturn({ from: "/findings?sev=high" });
    renderAt("/", "u1");
    expect(screen.getByTestId("where")).toHaveTextContent("/findings?sev=high");
    expect(sessionStorage.getItem("rs-sso-return")).toBeNull();
  });

  it("waits for the sign-in: nothing is used up while nobody is signed in", () => {
    stashSsoReturn({ from: "/audit" });
    const { rerender } = renderAt("/");
    expect(screen.getByTestId("where")).toHaveTextContent("/");
    rerender(
      <MemoryRouter initialEntries={["/"]}>
        <Where userId="u1" />
      </MemoryRouter>,
    );
    expect(screen.getByTestId("where")).toHaveTextContent("/audit");
  });

  it("never follows a kept value that is not a page of this app", () => {
    sessionStorage.setItem("rs-sso-return", "//evil.example/findings");
    renderAt("/", "u1");
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/$/);
  });

  it("leaves someone where they are when they did not land on the overview", () => {
    stashSsoReturn({ from: "/audit" });
    renderAt("/projects", "u1");
    expect(screen.getByTestId("where")).toHaveTextContent("/projects");
    // Used up all the same, so it cannot move them later.
    expect(sessionStorage.getItem("rs-sso-return")).toBeNull();
  });
});
