import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";

import { Badge, Button, Pagination, Segmented, SeverityBadge, StatusDot, Switch } from "./index";

describe("Button", () => {
  it("renders and handles clicks", async () => {
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Go</Button>);
    await userEvent.click(screen.getByRole("button", { name: "Go" }));
    expect(onClick).toHaveBeenCalledOnce();
  });

  it("is disabled and busy while loading", async () => {
    const onClick = vi.fn();
    render(
      <Button loading onClick={onClick}>
        Save
      </Button>,
    );
    const btn = screen.getByRole("button", { name: "Save" });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute("aria-busy", "true");
    await userEvent.click(btn);
    expect(onClick).not.toHaveBeenCalled();
  });
});

describe("SeverityBadge", () => {
  it("labels severity in text, not color alone", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
  });
});

describe("Badge / StatusDot", () => {
  it("renders children and labels", () => {
    render(
      <>
        <Badge tone="accent">Verified</Badge>
        <StatusDot tone="pending" label="Awaiting verification" />
      </>,
    );
    expect(screen.getByText("Verified")).toBeInTheDocument();
    expect(screen.getByText("Awaiting verification")).toBeInTheDocument();
  });
});

describe("Switch", () => {
  it("toggles", async () => {
    function Controlled() {
      const [on, setOn] = useState(false);
      return <Switch checked={on} onCheckedChange={setOn} aria-label="toggle" />;
    }
    render(<Controlled />);
    const sw = screen.getByRole("switch", { name: "toggle" });
    expect(sw).toHaveAttribute("aria-checked", "false");
    await userEvent.click(sw);
    expect(sw).toHaveAttribute("aria-checked", "true");
  });
});

describe("Segmented", () => {
  it("selects exactly one option and ignores deselect", async () => {
    function Controlled() {
      const [v, setV] = useState("all");
      return (
        <Segmented
          label="Role"
          value={v}
          onChange={setV}
          options={[
            { value: "all", label: "All", count: 3 },
            { value: "lead", label: "Lead", count: 1 },
          ]}
        />
      );
    }
    render(<Controlled />);
    const lead = screen.getByRole("radio", { name: /Lead/ });
    await userEvent.click(lead);
    expect(lead).toHaveAttribute("aria-checked", "true");
    await userEvent.click(lead); // clicking the active option must not clear selection
    expect(lead).toHaveAttribute("aria-checked", "true");
  });
});

describe("Pagination", () => {
  const base = { page: 1, pageCount: 1, total: 10, pageSize: 25, setPage: () => {} };

  it("hides when one page fits and no page size can be chosen", () => {
    const { container } = render(<Pagination {...base} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("keeps the rows-per-page choice visible on a single page", () => {
    render(<Pagination {...base} pageSizeOptions={[25, 50]} onPageSizeChange={() => {}} />);
    expect(screen.getByRole("combobox", { name: "Rows per page" })).toHaveTextContent("25");
    expect(screen.queryByRole("button", { name: "Next page" })).not.toBeInTheDocument();
  });

  it("jumps to the first and last page", async () => {
    const setPage = vi.fn();
    render(<Pagination page={2} pageCount={5} total={120} pageSize={25} setPage={setPage} />);
    expect(screen.getByText("26–50 of 120")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Last page" }));
    await userEvent.click(screen.getByRole("button", { name: "First page" }));
    expect(setPage.mock.calls).toEqual([[5], [1]]);
  });
});
