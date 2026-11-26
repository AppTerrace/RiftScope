import { ChevronLeft, ChevronRight } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link, useNavigate } from "react-router-dom";

import { Button } from "@/components/ui";
import type { Walk } from "./useFindingWalk";

function typing(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName) || target.isContentEditable;
}

/** J (next) and K (previous) walk the list, as in a mail client; not while
 *  typing or with a dialog open. */
function useWalkKeys(walk: Walk) {
  const navigate = useNavigate();
  const ref = useRef(walk);
  useEffect(() => {
    ref.current = walk;
  });
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey || typing(e.target)) return;
      if (document.querySelector("[role=dialog]")) return;
      const key = e.key.toLowerCase();
      const to = key === "j" ? ref.current.next : key === "k" ? ref.current.prev : null;
      if (!to) return;
      e.preventDefault();
      navigate(to, { replace: true });
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate]);
}

/** "3 of 74 in To triage", Previous and Next: the list the finding was opened
 *  from, walked without going back to it. Each step replaces the page in the
 *  browser's history, so Back returns to the list. */
export function FindingPager({ walk }: { walk: Walk }) {
  useWalkKeys(walk);
  const where = (
    <Link to={walk.list} className="text-fg-muted underline-offset-2 hover:text-fg hover:underline">
      {walk.view}
    </Link>
  );
  return (
    <nav aria-label="Findings in this list" className="flex items-center gap-2">
      <span className="text-xs text-fg-muted tabular-nums">
        {walk.position !== null ? (
          <>
            {walk.position.toLocaleString()} of {walk.total.toLocaleString()} in {where}
          </>
        ) : (
          <>No longer in {where}</>
        )}
      </span>
      {walk.prev ? (
        <Button asChild size="icon-sm" aria-label="Previous finding" title="Previous finding (K)">
          <Link to={walk.prev} replace>
            <ChevronLeft />
          </Link>
        </Button>
      ) : (
        <Button size="icon-sm" aria-label="Previous finding" disabled>
          <ChevronLeft />
        </Button>
      )}
      {walk.next ? (
        <Button asChild size="sm" aria-label="Next finding" title="Next finding (J)">
          <Link to={walk.next} replace>
            Next <ChevronRight />
          </Link>
        </Button>
      ) : (
        <Button size="sm" aria-label="Next finding" disabled>
          Next <ChevronRight />
        </Button>
      )}
    </nav>
  );
}
