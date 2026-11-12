import { Fragment } from "react";

import { displayAddress } from "@/lib/format";

/** A target's address for a table: it may break after a dot or a slash where
 *  the table is too narrow to show it on one line — never inside a name, and
 *  with nothing added to the text a person copies. */
export function TargetAddress({ baseUrl }: { baseUrl: string }) {
  const parts = displayAddress(baseUrl).split(/(?<=[./])/);
  return (
    <>
      {parts.map((part, i) => (
        <Fragment key={i}>
          {i > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </>
  );
}
