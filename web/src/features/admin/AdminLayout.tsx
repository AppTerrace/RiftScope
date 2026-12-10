import { Suspense } from "react";
import { NavLink, Outlet } from "react-router-dom";

import { LoadingState } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { cn } from "@/lib/cn";
import { ADMIN_NAV, canSee, type NavItem } from "@/lib/nav";

const SECTIONS: (NavItem["section"] | undefined)[] = [undefined, "People", "Scanning", "Installation"];

/** The Admin area: every page that administers the installation behind one
 *  menu entry, with a side menu of its own (a scrolling row on a phone). */
export function AdminLayout() {
  const { can } = useAuth();
  const items = ADMIN_NAV.filter((n) => canSee(n, can));
  return (
    <div className="min-h-full lg:grid lg:grid-cols-[208px_minmax(0,1fr)]">
      <nav
        aria-label="Admin"
        className="border-b border-border px-3 py-2 lg:sticky lg:top-0 lg:self-start lg:border-b-0 lg:py-4"
      >
        <div className="flex gap-1 overflow-x-auto lg:flex-col lg:gap-0 lg:overflow-visible">
          {SECTIONS.map((section) => {
            const inSection = items.filter((n) => n.section === section);
            if (inSection.length === 0) return null;
            return (
              <div key={section ?? "top"} className="flex shrink-0 gap-1 lg:flex-col lg:gap-px">
                {section && <p className="label-mono hidden px-2 pt-4 pb-1 lg:block">{section}</p>}
                <ul className="flex gap-1 lg:flex-col lg:gap-px">
                  {inSection.map((n) => (
                    <li key={n.id} className="shrink-0">
                      <NavLink
                        to={n.to}
                        end={n.to === "/admin"}
                        className={({ isActive }) =>
                          cn(
                            "flex h-8 pointer-coarse:h-11 items-center gap-2 rounded-[var(--radius-md)] px-2 text-sm whitespace-nowrap",
                            "transition-colors duration-[var(--dur-fast)]",
                            isActive
                              ? "bg-surface-active font-medium text-fg"
                              : "text-fg-muted hover:bg-surface-hover hover:text-fg",
                          )
                        }
                      >
                        <n.icon className="size-4 shrink-0" aria-hidden />
                        {n.label}
                      </NavLink>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      </nav>
      <div className="min-w-0">
        {/* Its pages are fetched when first opened: the side menu stays while they come. */}
        <Suspense fallback={<LoadingState />}>
          <Outlet />
        </Suspense>
      </div>
    </div>
  );
}
