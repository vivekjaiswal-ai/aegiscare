// ASC-RS original cosmetic helper. No IObit code or data is included.
// It hides elements marked by the bundled original rule set.
(function () {
  'use strict';
  if (typeof document === 'undefined') return;
  var selectors = ['.asc-rs-sponsored', '[data-asc-rs-ad]'];
  function sweep() {
    for (var i = 0; i < selectors.length; i += 1) {
      var nodes = document.querySelectorAll(selectors[i]);
      for (var j = 0; j < nodes.length; j += 1) {
        if (nodes[j] && nodes[j].style) nodes[j].style.display = 'none';
      }
    }
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', sweep, { once: true });
  } else {
    sweep();
  }
})();
