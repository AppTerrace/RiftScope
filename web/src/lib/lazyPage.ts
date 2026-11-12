import { lazy, type ComponentType, type LazyExoticComponent } from "react";

/** A page's code could not be fetched. The usual cause is an upgrade: the tab
 *  still runs the old shell, and the file it asks for was replaced. */
export class PageLoadError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause));
    this.name = "PageLoadError";
  }
}

/** A routed page whose code is fetched the first time it is shown, so it is
 *  not part of what every visit downloads. Render it under a Suspense. */
export function lazyPage(load: () => Promise<ComponentType>): LazyExoticComponent<ComponentType> {
  return lazy(() =>
    load().then(
      (Page) => ({ default: Page }),
      (cause: unknown) => {
        throw new PageLoadError(cause);
      },
    ),
  );
}
