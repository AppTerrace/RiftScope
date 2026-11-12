import "@testing-library/jest-dom/vitest";

// jsdom lacks the pointer-capture and scrolling APIs Radix Select calls when
// its listbox opens; without these stubs a test cannot pick an option.
Element.prototype.hasPointerCapture ??= () => false;
Element.prototype.setPointerCapture ??= () => {};
Element.prototype.releasePointerCapture ??= () => {};
Element.prototype.scrollIntoView ??= () => {};
// Nor Element.scrollTo, which the shell calls on <main> when the page changes.
Element.prototype.scrollTo ??= () => {};
