import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { TargetAddress } from "./TargetAddress";

const shown = (baseUrl: string) =>
  render(
    <span data-testid="a">
      <TargetAddress baseUrl={baseUrl} />
    </span>,
  ).getByTestId("a");

describe("a target's address in a table", () => {
  it("shows the host, then the path apart, and copies as itself", () => {
    const a = shown("https://newpassport-trial.example.test/application-publishing/auth/login");
    const parts = Array.from(a.querySelectorAll(".truncate"), (el) => el.textContent);
    expect(parts).toEqual(["newpassport-trial.example.test", "/application-publishing/auth/login"]);
    expect(a.textContent).toBe("newpassport-trial.example.test/application-publishing/auth/login");
  });

  it("gives the full address as its tooltip", () => {
    const a = shown("https://api.example.test:8443/v1/orders");
    expect(a.firstElementChild?.getAttribute("title")).toBe("api.example.test:8443/v1/orders");
  });

  it("shows an address without a path as one part", () => {
    const a = shown("android://com.android.insecurebankv2");
    expect(a.querySelectorAll(".truncate")).toHaveLength(1);
    expect(a.textContent).toBe("com.android.insecurebankv2");
  });
});
