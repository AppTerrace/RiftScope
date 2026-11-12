import { useEffect } from "react";
import { useLocation, useNavigate } from "react-router-dom";

import { takeSsoReturn } from "@/lib/nav";

/** Back from the identity provider, which always returns to "/": go on to the
 *  page that asked for the sign-in (kept by the sign-in page before leaving).
 *  Runs once someone is signed in, and the kept page is used at most once. */
export function useSsoReturn(userId: string | undefined): void {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  useEffect(() => {
    if (!userId) return;
    const to = takeSsoReturn();
    // Anywhere but the landing page, they have already chosen where to be.
    if (to && pathname === "/") navigate(to, { replace: true });
    // When someone signs in, not on each navigation.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userId]);
}
