import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";

import {
  Badge,
  Button,
  ConfirmAction,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  InfoTip,
  Input,
  Pagination,
  PanelHeader,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
  StatusDot,
  Switch,
} from "./index";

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

describe("Field", () => {
  it("ties the error to the control and announces it", () => {
    render(
      <Field id="f-url" label="Base URL" hint="Include the scheme." error="Must be https://">
        <Input id="f-url" />
      </Field>,
    );
    const input = screen.getByLabelText("Base URL");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAccessibleDescription("Must be https://");
    expect(screen.getByRole("alert")).toHaveTextContent("Must be https://");
  });

  it("ties the hint to the control when there is no error", () => {
    render(
      <Field id="f-name" label="Name" hint="Where it will be used.">
        <Input id="f-name" aria-describedby="f-name-hint" />
      </Field>,
    );
    const input = screen.getByLabelText("Name");
    expect(input).toHaveAttribute("aria-describedby", "f-name-hint");
    expect(input).not.toHaveAttribute("aria-invalid");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("reaches a control inside its child, and keeps what the control already says", () => {
    render(
      <>
        <p id="elsewhere">Shown to clients.</p>
        <Field id="f-role" label="Role" error="Choose a role.">
          <Select value="a">
            {/* Names this field's hint by hand, as older forms do: the error is on screen instead. */}
            <SelectTrigger id="f-role" aria-describedby="elsewhere f-role-hint">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="a">A</SelectItem>
            </SelectContent>
          </Select>
        </Field>
      </>,
    );
    const trigger = screen.getByRole("combobox");
    expect(trigger).toHaveAttribute("aria-describedby", "elsewhere f-role-error");
    expect(trigger).toHaveAttribute("aria-invalid", "true");
  });

  it("leaves a control that says it is valid alone, and children that are not controls", () => {
    render(
      <Field id="f-pass" label="Password" error="Caps Lock is on">
        <div data-testid="row">
          <Input id="f-pass" aria-invalid={false} />
          <button type="button">Show</button>
        </div>
      </Field>,
    );
    expect(screen.getByLabelText("Password")).toHaveAttribute("aria-invalid", "false");
    expect(screen.getByLabelText("Password")).toHaveAccessibleDescription("Caps Lock is on");
    expect(screen.getByTestId("row")).not.toHaveAttribute("aria-describedby");
  });
});

describe("InfoTip", () => {
  it("opens the explanation on a click and closes it on Escape", async () => {
    const user = userEvent.setup();
    render(<InfoTip label="About passive rate">Requests per second while the scan only watches.</InfoTip>);
    expect(screen.queryByText("Requests per second while the scan only watches.")).not.toBeInTheDocument();
    const button = screen.getByRole("button", { name: "About passive rate" });
    await user.click(button);
    expect(screen.getByRole("dialog", { name: "About passive rate" })).toHaveTextContent(
      "Requests per second while the scan only watches.",
    );
    expect(button).toHaveAttribute("aria-expanded", "true");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(button).toHaveFocus();
  });

  it("does not click the row it sits in", async () => {
    const user = userEvent.setup();
    const onRow = vi.fn();
    render(
      // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions
      <div onClick={onRow}>
        Row <InfoTip label="About the row">What the row is.</InfoTip>
      </div>,
    );
    await user.click(screen.getByRole("button", { name: "About the row" }));
    await user.click(screen.getByRole("dialog", { name: "About the row" }));
    expect(onRow).not.toHaveBeenCalled();
  });
});

describe("Field tip / PanelHeader info", () => {
  it("puts a field's tip beside its label and keeps it as the control's description", async () => {
    const user = userEvent.setup();
    render(
      <Field id="f-ua" label="User-Agent" hint="Optional" tip="Sent on every request.">
        <Input id="f-ua" />
      </Field>,
    );
    const input = screen.getByLabelText("User-Agent");
    expect(input).toHaveAttribute("aria-describedby", "f-ua-hint f-ua-tip");
    expect(input).toHaveAccessibleDescription("Optional Sent on every request.");
    await user.click(screen.getByRole("button", { name: "About User-Agent" }));
    expect(screen.getByRole("dialog", { name: "About User-Agent" })).toHaveTextContent("Sent on every request.");
  });

  it("keeps the tip after an error replaces the hint", () => {
    render(
      <Field id="f-n" label="Rate" hint="Requests per second" tip="How fast." error="Between 1 and 50">
        <Input id="f-n" />
      </Field>,
    );
    expect(screen.getByLabelText("Rate")).toHaveAttribute("aria-describedby", "f-n-error f-n-tip");
  });

  it("opens a panel's explanation from beside its title", async () => {
    const user = userEvent.setup();
    render(<PanelHeader eyebrow="Engine" title="Engine settings" info="How every scan behaves on the wire." />);
    expect(screen.getByRole("heading", { name: "Engine settings" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "About Engine settings" }));
    expect(screen.getByRole("dialog", { name: "About Engine settings" })).toHaveTextContent(
      "How every scan behaves on the wire.",
    );
  });
});

describe("SelectTrigger", () => {
  // A test sees no stylesheet, so this checks what decides the width there:
  // the trigger's own is the .select-trigger rule (styles/index.css, in the
  // components layer that every utility outranks), not the w-full utility,
  // which came later in the stylesheet and beat a caller's w-36 or w-auto.
  it("fills its line by default, and leaves the width to a caller who gives one", () => {
    render(
      <>
        <Select value="a">
          <SelectTrigger aria-label="Plain">
            <SelectValue />
          </SelectTrigger>
        </Select>
        <Select value="a">
          <SelectTrigger aria-label="Narrow" className="w-36">
            <SelectValue />
          </SelectTrigger>
        </Select>
      </>,
    );
    for (const name of ["Plain", "Narrow"]) {
      const trigger = screen.getByRole("combobox", { name });
      expect(trigger).toHaveClass("select-trigger");
      expect(trigger).not.toHaveClass("w-full");
    }
    expect(screen.getByRole("combobox", { name: "Narrow" })).toHaveClass("w-36");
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

describe("Dialog · something typed and not saved", () => {
  function Form({ onOpenChange }: { onOpenChange: (open: boolean) => void }) {
    const [text, setText] = useState("");
    return (
      <Dialog open onOpenChange={onOpenChange}>
        <DialogContent
          title="New note"
          dirty={text !== ""}
          footer={
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
          }
        >
          <input aria-label="Note" value={text} onChange={(e) => setText(e.target.value)} />
        </DialogContent>
      </Dialog>
    );
  }

  it("closes at once on Escape while nothing is typed", async () => {
    const onOpenChange = vi.fn();
    render(<Form onOpenChange={onOpenChange} />);
    await userEvent.keyboard("{Escape}");
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("asks before Escape or the ✕ throws away what was typed, and keeps it on Keep editing", async () => {
    const onOpenChange = vi.fn();
    render(<Form onOpenChange={onOpenChange} />);
    await userEvent.type(screen.getByRole("textbox", { name: "Note" }), "half a thought");

    await userEvent.keyboard("{Escape}");
    expect(onOpenChange).not.toHaveBeenCalled();
    expect(screen.getByRole("alertdialog", { name: "Discard what you typed?" })).toBeInTheDocument();
    // The safe answer has the focus, so Enter keeps the text.
    expect(screen.getByRole("button", { name: "Keep editing" })).toHaveFocus();
    await userEvent.keyboard("{Enter}");
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Note" })).toHaveValue("half a thought");
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(onOpenChange).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Discard" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("lets the dialog's own Cancel close without a second question", async () => {
    const onOpenChange = vi.fn();
    render(<Form onOpenChange={onOpenChange} />);
    await userEvent.type(screen.getByRole("textbox", { name: "Note" }), "x");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });
});

describe("ConfirmAction", () => {
  it("runs the action only from the question's own button", async () => {
    const onConfirm = vi.fn();
    render(
      <ConfirmAction title="Delete the rule?" description="Scans stop checking it." confirmLabel="Delete rule" onConfirm={onConfirm}>
        <Button aria-label="Delete x-frame-options">Delete</Button>
      </ConfirmAction>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Delete x-frame-options" }));
    const question = screen.getByRole("dialog", { name: "Delete the rule?" });
    expect(question).toHaveTextContent("Scans stop checking it.");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onConfirm).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Delete x-frame-options" }));
    await userEvent.click(screen.getByRole("button", { name: "Delete rule" }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });
});
