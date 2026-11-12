import { RotateCw, TriangleAlert } from "lucide-react";
import { Component, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";

import { Button } from "@/components/ui";
import { PageLoadError } from "@/lib/lazyPage";

/** Catches a render error in the routed page so it takes down that page only:
 *  the sidebar, command menu and status bar stay usable, and the way out is on
 *  screen. Without it React unmounts the whole app and leaves a blank window.
 *  A page whose code could not be fetched ends here too. Navigating to another
 *  page clears it. */
export function RouteErrorBoundary({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  return <Boundary pathname={pathname}>{children}</Boundary>;
}

interface Props {
  pathname: string;
  children: ReactNode;
}

interface State {
  error: Error | null;
}

class Boundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: unknown): State {
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }

  componentDidUpdate(prev: Props) {
    if (this.state.error && prev.pathname !== this.props.pathname) this.reset();
  }

  reset = () => this.setState({ error: null });

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    const notFetched = error instanceof PageLoadError;
    return (
      <div role="alert" className="flex flex-col items-center px-6 py-20 text-center">
        <div className="reticle grid size-10 place-items-center border border-dashed border-danger/50 text-danger">
          <TriangleAlert className="size-4" aria-hidden />
        </div>
        <p className="mt-4 text-sm font-medium text-fg">
          {notFetched ? "This page couldn't be loaded" : "This page couldn't be shown"}
        </p>
        <p className="mt-1 max-w-sm text-sm text-fg-muted">
          {notFetched
            ? "Its code could not be fetched. RiftScope may have been updated since this tab was opened, or the connection dropped: reload to get the current version."
            : "Something went wrong while drawing it. Reload to try again, or go back to the overview — the rest of RiftScope still works."}
        </p>
        {error.message && (
          <p className="mt-2 max-w-md font-mono text-xs [overflow-wrap:anywhere] text-fg-subtle">{error.message}</p>
        )}
        <div className="mt-4 flex items-center gap-2">
          <Button size="sm" variant="primary" onClick={() => window.location.reload()}>
            <RotateCw /> Reload
          </Button>
          <Button asChild size="sm">
            {/* On the overview itself the path does not change, so the link clears the error by hand. */}
            <Link to="/" onClick={this.props.pathname === "/" ? this.reset : undefined}>
              Back to overview
            </Link>
          </Button>
        </div>
      </div>
    );
  }
}
