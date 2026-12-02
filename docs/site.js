// Light or dark, chosen by the visitor and remembered on this device.
// Light is the default. Each page also sets the theme in its <head>, before
// anything is drawn, so a dark page never flashes white on the way in.
(function () {
  var root = document.documentElement;
  var button = document.getElementById('themeToggle');

  function current() { return root.getAttribute('data-theme') === 'dark' ? 'dark' : 'light'; }

  function apply(theme) {
    if (theme === 'dark') root.setAttribute('data-theme', 'dark');
    else root.removeAttribute('data-theme');
    if (!button) return;
    // The button names the theme it switches to.
    button.textContent = theme === 'dark' ? 'Light mode' : 'Dark mode';
    button.setAttribute('aria-pressed', theme === 'dark' ? 'true' : 'false');
  }

  apply(current());
  if (button) {
    button.addEventListener('click', function () {
      var next = current() === 'dark' ? 'light' : 'dark';
      apply(next);
      try { localStorage.setItem('hidhop-theme', next); } catch (e) {}
    });
  }
})();
