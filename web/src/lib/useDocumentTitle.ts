import { useEffect } from "react";

const APP = "RiftScope";

/** Names the browser tab after the page, most specific part first, so tabs and
 *  history entries can be told apart: "Storefront · Q4 Assessment · RiftScope". */
export function useDocumentTitle(...parts: (string | null | undefined)[]) {
  const title = [...parts.filter(Boolean), APP].join(" · ");
  useEffect(() => {
    document.title = title;
  }, [title]);
}
