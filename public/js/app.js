// Masar – small progressive enhancements. Everything works without JavaScript.
// Loaded as an external file so the Content-Security-Policy can forbid inline scripts.
(function () {
  'use strict';
  document.documentElement.classList.add('js');

  document.addEventListener('DOMContentLoaded', function () {
    document.body.classList.add('js');

    // Drawer menu
    document.querySelectorAll('[data-drawer-open]').forEach(function (b) {
      b.addEventListener('click', function () { document.body.classList.add('drawer-open'); });
    });
    document.querySelectorAll('[data-drawer-close]').forEach(function (b) {
      b.addEventListener('click', function () { document.body.classList.remove('drawer-open'); });
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') document.body.classList.remove('drawer-open');
    });

    // Show / hide password
    document.querySelectorAll('[data-reveal]').forEach(function (b) {
      b.addEventListener('click', function () {
        var input = document.getElementById(b.getAttribute('data-reveal'));
        if (!input) return;
        var show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        b.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      });
    });

    // Toggle panels (route filters)
    document.querySelectorAll('[data-toggle]').forEach(function (b) {
      b.addEventListener('click', function () {
        var el = document.getElementById(b.getAttribute('data-toggle'));
        if (el) el.classList.toggle('open');
      });
    });

    // Top-up presets
    document.querySelectorAll('[data-amount]').forEach(function (b) {
      b.addEventListener('click', function () {
        var input = document.getElementById('amount');
        if (input) { input.value = b.getAttribute('data-amount'); input.focus(); }
      });
    });

    // Preferences save on change
    document.querySelectorAll('form[data-autosubmit]').forEach(function (f) {
      f.addEventListener('change', function () { f.requestSubmit ? f.requestSubmit() : f.submit(); });
    });

    // Avoid double submits on payment forms
    document.querySelectorAll('form[action$="/pay"], form[action="/wallet/topup"]').forEach(function (f) {
      f.addEventListener('submit', function () {
        var btn = f.querySelector('button[type="submit"]');
        if (btn) btn.disabled = true;
      });
    });
  });
})();
