import { displayAddress } from "@/lib/format";

/** A target's address for a table, on one line however long it is: the host
 *  first and whole where it fits, then its path, dimmed, cut short with an
 *  ellipsis where the column runs out. The full address is its tooltip, and
 *  is what a person copies. Its cell must let it shrink (`TARGET_CELL`). */
export function TargetAddress({ baseUrl }: { baseUrl: string }) {
  const address = displayAddress(baseUrl);
  const cut = address.indexOf("/");
  const host = cut === -1 ? address : address.slice(0, cut);
  const path = cut === -1 ? "" : address.slice(cut);
  return (
    <span className="flex max-w-full min-w-0" title={address}>
      <span className="max-w-full shrink-0 truncate">{host}</span>
      {path && <span className="min-w-0 truncate text-fg-subtle">{path}</span>}
    </span>
  );
}

/** For the table cell holding a `TargetAddress`: it takes the room the other
 *  columns leave, and no more, so a long address is cut short instead of
 *  stretching the row or wrapping over several lines. The other cells of the
 *  row should not wrap (`whitespace-nowrap`), as they are sized to fit. */
export const TARGET_CELL = "w-full max-w-0";
