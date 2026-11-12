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
  it("may break after a dot, never inside a name, and copies as itself", () => {
    const a = shown("android://com.android.insecurebankv2");
    expect(a.innerHTML).toBe("com.<wbr>android.<wbr>insecurebankv2");
    expect(a.textContent).toBe("com.android.insecurebankv2");
  });

  it("may break after a slash of a path too", () => {
    const a = shown("https://api.example.test:8443/v1/orders");
    expect(a.innerHTML).toBe("api.<wbr>example.<wbr>test:8443/<wbr>v1/<wbr>orders");
    expect(a.textContent).toBe("api.example.test:8443/v1/orders");
  });

  it("leaves a name without dots whole", () => {
    expect(shown("https://localhost").innerHTML).toBe("localhost");
  });
});
