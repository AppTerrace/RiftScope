import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { CweListed } from "./CweListed";

describe("CweListed", () => {
  it("is absent for a finding with no weakness class", () => {
    const none = render(
      <CweListed finding={{ cwe: "CWE-0", cwe_listed: { name: "", state: "none", list_version: "5.0", why_not: "" } }} />,
    );
    expect(none.container).toBeEmptyDOMElement();
    const old = render(<CweListed finding={{ cwe: "CWE-79" }} />);
    expect(old.container).toBeEmptyDOMElement();
  });

  it("says the list's name of the weakness and which version said so, behind a tip", async () => {
    const user = userEvent.setup();
    render(
      <CweListed
        finding={{
          cwe: "CWE-79",
          cwe_listed: {
            name: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
            state: "allowed",
            list_version: "5.0",
            why_not: "",
          },
        }}
      />,
    );
    expect(screen.queryByText(/Cross-site Scripting/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "About CWE-79" }));
    expect(screen.getByText(/Cross-site Scripting/)).toBeInTheDocument();
    expect(screen.getByText("CWE List Version 5.0")).toBeInTheDocument();
    expect(screen.getByText("Allowed")).toBeInTheDocument();
    expect(screen.queryByText(/Kept as it was filed/)).not.toBeInTheDocument();
  });

  it("gives the list's reason where the identifier does not classify a vulnerability", async () => {
    const user = userEvent.setup();
    render(
      <CweListed
        finding={{
          cwe: "CWE-613",
          cwe_listed: {
            name: "DEPRECATED: Insufficient Session Expiration",
            state: "deprecated",
            list_version: "5.0",
            why_not: "CWE-613 is deprecated in CWE List Version 5.0: Consider CWE-1462 and its descendants.",
          },
        }}
      />,
    );
    await user.click(screen.getByRole("button", { name: "About CWE-613" }));
    expect(screen.getByText("Deprecated")).toBeInTheDocument();
    expect(screen.getByText(/Consider CWE-1462/)).toBeInTheDocument();
    expect(screen.getByText(/Kept as it was filed/)).toBeInTheDocument();
  });
});
