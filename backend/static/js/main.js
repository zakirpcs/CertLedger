// CSRF: every POST carries the page's token (see app/csrf.py).
(function () {
  const meta = document.querySelector('meta[name="csrf-token"]');
  const token = meta ? meta.content : '';
  if (!token) return;
  const addField = (form) => {
    if ((form.getAttribute('method') || '').toLowerCase() !== 'post' || form.querySelector('input[name="csrf_token"]')) return;
    const input = document.createElement('input');
    input.type = 'hidden'; input.name = 'csrf_token'; input.value = token;
    form.appendChild(input);
  };
  const addAll = () => document.querySelectorAll('form').forEach(addField);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', addAll); else addAll();
  // Forms added later, or submitted before DOMContentLoaded handlers ran.
  document.addEventListener('submit', (e) => addField(e.target), true);
  const nativeFetch = window.fetch.bind(window);
  window.fetch = (input, init = {}) => {
    const method = (init.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
    const url = new URL(input instanceof Request ? input.url : input, location.href);
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && url.origin === location.origin) {
      const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
      headers.set('X-CSRF-Token', token);
      init = { ...init, headers };
    }
    return nativeFetch(input, init);
  };
})();

// ── Custom alert modal ────────────────────────────────────────
(function () {
  const TYPES = {
    error:   { icon: 'bi-x-circle-fill',          title: 'Error'   },
    warning: { icon: 'bi-exclamation-triangle-fill', title: 'Warning' },
    success: { icon: 'bi-check-circle-fill',       title: 'Success' },
    info:    { icon: 'bi-info-circle-fill',         title: 'Info'    },
  };

  const overlay  = document.getElementById('clAlertOverlay');
  const box      = document.getElementById('clAlertBox');
  const stripe   = document.getElementById('clAlertStripe');
  const iconEl   = document.getElementById('clAlertIcon');
  const iconWrap = document.getElementById('clAlertIconWrap');
  const titleEl  = document.getElementById('clAlertTitle');
  const msgEl    = document.getElementById('clAlertMsg');
  const closeBtn = document.getElementById('clAlertClose');

  function close() {
    overlay.classList.remove('cl-alert-visible');
    overlay.removeAttribute('data-type');
  }

  closeBtn.addEventListener('click', close);
  overlay.addEventListener('click', e => { if (e.target === overlay) close(); });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && overlay.classList.contains('cl-alert-visible')) close();
  });

  window.showCLAlert = function (message, type, title) {
    type = TYPES[type] ? type : 'error';
    const cfg = TYPES[type];

    // Remove previous type classes
    box.className = 'cl-alert-box cl-alert-type-' + type;

    titleEl.textContent = title || cfg.title;
    msgEl.textContent   = message;

    iconEl.className = 'bi ' + cfg.icon;

    overlay.classList.add('cl-alert-visible');
    closeBtn.focus();
  };
})();

// ── Custom confirm modal ──────────────────────────────────────
(function () {
  const TYPES = {
    warning: { icon: 'bi-exclamation-triangle-fill', title: 'Confirm',      btn: '#f59e0b' },
    danger:  { icon: 'bi-x-octagon-fill',            title: 'Are you sure?', btn: '#ef4444' },
    info:    { icon: 'bi-info-circle-fill',           title: 'Confirm',      btn: '#3b82f6' },
  };

  const overlay   = document.getElementById('clConfirmOverlay');
  if (!overlay) return;                        // not on every page

  const box       = document.getElementById('clConfirmBox');
  const stripe    = document.getElementById('clConfirmStripe');
  const iconEl    = document.getElementById('clConfirmIcon');
  const iconWrap  = document.getElementById('clConfirmIconWrap');
  const titleEl   = document.getElementById('clConfirmTitle');
  const msgEl     = document.getElementById('clConfirmMsg');
  const cancelBtn = document.getElementById('clConfirmCancel');
  const okBtn     = document.getElementById('clConfirmOk');

  let _cb = null;

  function close() { overlay.classList.remove('cl-alert-visible'); _cb = null; }

  cancelBtn.addEventListener('click', close);
  overlay.addEventListener('click', e => { if (e.target === overlay) close(); });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && overlay.classList.contains('cl-alert-visible')) close();
  });

  okBtn.addEventListener('click', () => {
    const cb = _cb;
    close();
    if (cb) cb();
  });

  window.showCLConfirm = function (message, type, onConfirm) {
    type = TYPES[type] ? type : 'warning';
    const cfg = TYPES[type];

    box.className        = 'cl-alert-box cl-alert-type-' + type;
    stripe.style.background   = cfg.btn;
    iconEl.className     = 'bi ' + cfg.icon;
    iconWrap.style.color = cfg.btn;
    titleEl.textContent  = cfg.title;
    msgEl.textContent    = message;
    okBtn.style.background = cfg.btn;

    _cb = onConfirm;
    overlay.classList.add('cl-alert-visible');
    okBtn.focus();
  };
})();

// ── Toast notifications ───────────────────────────────────────
(function () {
  const TYPES = {
    success: { icon: 'bi-check-circle-fill',          title: 'Success' },
    error:   { icon: 'bi-x-circle-fill',              title: 'Error'   },
    warning: { icon: 'bi-exclamation-triangle-fill',  title: 'Warning' },
    info:    { icon: 'bi-info-circle-fill',            title: 'Info'    },
  };

  const stack = document.getElementById('clToastStack');

  // action (optional): { label, href, onClick } adds a link after the message.
  window.showCLToast = function (message, type, duration, action) {
    type     = TYPES[type] ? type : 'info';
    duration = duration != null ? duration : 3500;
    const cfg = TYPES[type];

    const toast = document.createElement('div');
    toast.className = 'cl-toast cl-toast-' + type;
    toast.setAttribute('role', 'alert');
    toast.innerHTML =
      `<span class="cl-toast-icon"><i class="bi ${cfg.icon}"></i></span>` +
      `<div class="cl-toast-body">` +
        `<div class="cl-toast-title">${cfg.title}</div>` +
        `<div class="cl-toast-msg"></div>` +
      `</div>` +
      `<button class="cl-toast-close" aria-label="Dismiss"><i class="bi bi-x"></i></button>` +
      `<div class="cl-toast-progress"></div>`;

    toast.querySelector('.cl-toast-msg').textContent = message;
    if (action) {
      const a = document.createElement('a');
      a.href = action.href || '#'; a.className = 'cl-toast-action'; a.textContent = action.label;
      if (action.onClick) a.addEventListener('click', (e) => { if (action.onClick(e) !== false) dismiss(); });
      toast.querySelector('.cl-toast-msg').append(' ', a);
    }
    stack.appendChild(toast);

    const progress = toast.querySelector('.cl-toast-progress');
    progress.style.width = '100%';
    requestAnimationFrame(() => {
      progress.style.transition = `width ${duration}ms linear`;
      progress.style.width = '0%';
    });

    function dismiss() {
      toast.classList.add('cl-toast-out');
      toast.addEventListener('animationend', () => toast.remove(), { once: true });
    }

    toast.querySelector('.cl-toast-close').addEventListener('click', dismiss);
    const timer = setTimeout(dismiss, duration);
    toast.addEventListener('mouseenter', () => clearTimeout(timer));
    toast.addEventListener('mouseleave', () => setTimeout(dismiss, 800));
  };

  // One-time hints set by the server at sign-in (cookie cl_hint), shown once as a toast.
  const hint = (document.cookie.match(/(?:^|; )cl_hint=([^;]*)/) || [])[1];
  if (hint) {
    document.cookie = 'cl_hint=; Max-Age=0; path=/; secure; samesite=lax';
    if (hint === '2fa') {
      window.showCLToast("Two-factor sign-in is off for your account. Turn it on so a stolen password alone can't sign in.", 'info', 10000, {
        label: 'Set it up', href: '/account/2fa',
        onClick: (e) => {
          const dlg = document.getElementById('twofaModal');
          if (dlg && window.bootstrap) { e.preventDefault(); bootstrap.Modal.getOrCreateInstance(dlg).show(); }
        },
      });
    }
  }
})();

// ── Live search (fetch, no full reload) ──────────────────────
// opts: { delay: ms debounce, minChars: only fire once the box has at
//         least this many chars — an empty box always fires (a reset) }
window.liveSearch = function (formId, resultIds, opts) {
  opts = opts || {};
  if (typeof opts === 'number') opts = { delay: opts };   // legacy signature
  var delay    = opts.delay    != null ? opts.delay    : 400;
  var minChars = opts.minChars != null ? opts.minChars : 0;
  var form = document.getElementById(formId);
  if (!form) return;
  if (typeof resultIds === 'string') resultIds = [resultIds];

  var timer;

  function run() {
    var params = new URLSearchParams(new FormData(form));
    var url = (form.getAttribute('action') || location.pathname) + '?' + params;

    resultIds.forEach(function (id) {
      var el = document.getElementById(id);
      if (el) { el.style.opacity = '0.35'; el.style.pointerEvents = 'none'; }
    });

    fetch(url)
      .then(function (r) { return r.text(); })
      .then(function (html) {
        var doc = new DOMParser().parseFromString(html, 'text/html');
        resultIds.forEach(function (id) {
          var fresh = doc.getElementById(id);
          var stale = document.getElementById(id);
          if (stale && fresh) stale.replaceWith(fresh);
          else if (stale) { stale.style.opacity = ''; stale.style.pointerEvents = ''; }
        });
        history.replaceState(null, '', url);
      })
      .catch(function () {
        resultIds.forEach(function (id) {
          var el = document.getElementById(id);
          if (el) { el.style.opacity = ''; el.style.pointerEvents = ''; }
        });
      });
  }

  form.addEventListener('submit', function (e) {
    if (e.submitter && e.submitter.hasAttribute('formaction')) return;   // e.g. Export CSV: a real request
    e.preventDefault();
    clearTimeout(timer);
    run();
  });

  form.querySelectorAll('input[type="text"], input[type="search"], input:not([type])').forEach(function (el) {
    el.addEventListener('input', function () {
      clearTimeout(timer);
      var len = this.value.trim().length;
      // Fire when cleared (reset to default view) or past the threshold;
      // stay quiet for 1..minChars-1 characters.
      if (len === 0 || len >= minChars) {
        timer = setTimeout(run, delay);
      }
    });
  });

  form.querySelectorAll('select').forEach(function (el) {
    el.addEventListener('change', function () {
      clearTimeout(timer);
      timer = setTimeout(run, 0);
    });
  });
};

// Drag and drop for CSR upload
document.addEventListener('DOMContentLoaded', () => {
  const area = document.getElementById('uploadArea');
  if (!area) return;

  ['dragenter', 'dragover'].forEach(e => {
    area.addEventListener(e, ev => { ev.preventDefault(); area.classList.add('has-file'); });
  });
  ['dragleave', 'drop'].forEach(e => {
    area.addEventListener(e, ev => {
      ev.preventDefault();
      if (e === 'drop') {
        const file = ev.dataTransfer.files[0];
        if (file) {
          document.getElementById('csrFile').files = ev.dataTransfer.files;
          document.getElementById('fileName').textContent = file.name;
          document.getElementById('fileInfo').classList.remove('d-none');
        }
      } else {
        area.classList.remove('has-file');
      }
    });
  });
});

// ── Tables → cards on phones ───────────────────────────────────
// Tables marked .cl-stack become one card per row below 768px (see CSS).
// Each cell gets its column heading as data-label, so templates need no
// per-cell markup. "#" columns are hidden on phones; the first other
// column is the card's title; an unlabelled/"Actions" column holds buttons.
document.querySelectorAll('table.cl-stack').forEach((table) => {
  const heads = [...table.querySelectorAll('thead th')].map((th) => th.textContent.trim());
  let primary = heads.findIndex((h) => h && h !== '#');
  table.querySelectorAll('tbody tr').forEach((tr) => {
    [...tr.children].forEach((td, i) => {
      if (td.hasAttribute('colspan')) { td.classList.add('cl-stack-full'); return; }
      const label = heads[i] || '';
      if (label === '#') td.classList.add('cl-stack-hide');
      else if (i === primary) td.classList.add('cl-stack-title');
      else if (!label || /^actions?$/i.test(label)) td.classList.add('cl-stack-actions');
      else {
        td.dataset.label = label;
        // One wrapper, so text and inline markup (links, <strong>) flow together in the card.
        const val = document.createElement('div');
        val.className = 'cl-stack-val';
        while (td.firstChild) val.appendChild(td.firstChild);
        td.appendChild(val);
      }
    });
  });
});
