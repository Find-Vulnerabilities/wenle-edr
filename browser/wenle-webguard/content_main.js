// Runs in the page's main world at document_start. It only counts calls; it
// never reads page content, form values or credentials. The isolated content
// script reads the counts from data attributes on <html>.

(() => {
  try {
    const state = { popups: 0 };
    const sync = () => {
      document.documentElement.dataset.wenlePopups = String(state.popups);
    };
    const originalOpen = window.open;
    window.open = function (...args) {
      state.popups += 1;
      sync();
      try {
        return originalOpen.apply(this, args);
      } catch {
        return null;
      }
    };
    sync();
  } catch {
    // A page with a frozen window can still be assessed by static features.
  }
})();
