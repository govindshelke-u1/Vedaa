(function () {
  var root = document.documentElement;
  try { if (localStorage.getItem('prepspace-theme') === 'dark') root.setAttribute('data-theme', 'dark'); } catch (e) {}
  document.addEventListener('DOMContentLoaded', function () {
    var btn = document.getElementById('themeBtn');
    function icon() { btn.textContent = root.getAttribute('data-theme') === 'dark' ? '\u2600' : '\u263E'; }
    if (btn) { icon(); btn.addEventListener('click', function () {
      var dark = root.getAttribute('data-theme') === 'dark';
      if (dark) root.removeAttribute('data-theme'); else root.setAttribute('data-theme', 'dark');
      try { localStorage.setItem('prepspace-theme', dark ? 'light' : 'dark'); } catch (e) {}
      icon();
    }); }
    var y = document.getElementById('yr'); if (y) y.textContent = new Date().getFullYear();
    var todo = 0;
    document.querySelectorAll('[data-v]').forEach(function (el) {
      var t = el.textContent.trim();
      if (t.indexOf('{{') === 0) { el.classList.add('todo'); todo++; }
      else if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(t) && !el.querySelector('a')) { el.innerHTML = '<a href="mailto:' + t + '">' + t + '</a>'; }
    });
    var d = document.getElementById('draftBanner');
    if (d && todo) { d.classList.add('show'); d.textContent = 'DRAFT: ' + todo + ' business detail(s) in red are not filled in yet. Fill them in legal-details.json and run fill_legal_details.py before applying to PhonePe.'; }
  });
})();
