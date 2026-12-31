(function () {
  'use strict';
  const { esc, normalizeSan, sanType, sanValue } = window.CertLib;

  // ── Certificate type ───────────────────────────────────────────
  const TYPE_TEXT = {
    server: {
      cn: 'api.example.com', cnHint: 'Primary hostname, domain, or service name.',
      sanHint: 'DNS names and IPs clients connect to: at least one is required. <kbd>Enter</kbd> or <kbd>,</kbd> to add each one.',
    },
    client: {
      cn: 'Jane Smith  or  billing-service', cnHint: 'Who this certificate identifies: a person, device or service name.',
      sanHint: 'Optional: an email (jane@example.com), a service DNS name or a URI identity. <kbd>Enter</kbd> or <kbd>,</kbd> to add each one.',
    },
    both: {
      cn: 'billing.internal.example.com', cnHint: 'The service\u2019s hostname.',
      sanHint: 'DNS names and IPs this service is reached at: at least one is required. <kbd>Enter</kbd> or <kbd>,</kbd> to add each one.',
    },
  };
  const certType = () => document.querySelector('input[name="certType"]:checked').value;
  const needsAddress = (t) => t === 'server' || t === 'both';

  function syncType() {
    const t = TYPE_TEXT[certType()];
    document.getElementById('cn').placeholder = t.cn;
    document.getElementById('cnHint').textContent = t.cnHint;
    document.getElementById('sanHint').innerHTML = t.sanHint;
    document.getElementById('submitCertType').value = certType();
    document.getElementById('certTypeDesc').textContent = document.querySelector('input[name="certType"]:checked').dataset.desc || '';
  }
  document.querySelectorAll('input[name="certType"]').forEach((el) => el.addEventListener('change', syncType));
  document.querySelectorAll('input[name="keySize"]').forEach((el) => el.addEventListener('change', () => {
    document.getElementById('keySizeDesc').textContent = el.dataset.desc;
  }));
  syncType();

  // ── SAN tag input ──────────────────────────────────────────────
  let sanList = [];
  const sanInputEl = document.getElementById('sanInput');
  const sanTagsEl = document.getElementById('sanTags');
  const sanHiddenEl = document.getElementById('sanHidden');

  function addSan(raw) {
    const val = normalizeSan(raw);
    if (val && !sanList.includes(val)) { sanList.push(val); renderSanTags(); }
    sanInputEl.value = '';
  }
  function removeSan(i) { sanList.splice(i, 1); renderSanTags(); }
  window.removeSan = removeSan;

  function renderSanTags() {
    sanTagsEl.innerHTML = sanList.map((s, i) =>
      `<span class="san-chip"><span class="san-type">${esc(sanType(s))}</span><span class="san-val">${esc(sanValue(s))}</span>` +
      `<button type="button" onclick="removeSan(${i})" aria-label="Remove ${esc(s)}">&times;</button></span>`).join('');
    sanHiddenEl.value = JSON.stringify(sanList);
  }

  sanInputEl.addEventListener('keydown', (e) => {
    if (['Enter', ',', 'Tab'].includes(e.key)) { e.preventDefault(); addSan(sanInputEl.value); }
    if (e.key === 'Backspace' && !sanInputEl.value && sanList.length) removeSan(sanList.length - 1);
  });
  sanInputEl.addEventListener('blur', () => { if (sanInputEl.value.trim()) addSan(sanInputEl.value); });
  sanInputEl.addEventListener('paste', (e) => {
    e.preventDefault();
    (e.clipboardData || window.clipboardData).getData('text').split(/[\n,\s]+/).forEach(addSan);
  });

  if (!window.CertLib.hasWebCrypto) {
    const note = document.getElementById('httpCryptoNote');
    if (note) note.style.display = '';
  }

  // ── Generate ───────────────────────────────────────────────────
  const generateBtn = document.getElementById('generateBtn');
  const outputPlaceholder = document.getElementById('outputPlaceholder');
  const cnInput = document.getElementById('cn');

  generateBtn.addEventListener('click', async () => {
    if (!cnInput.value.trim()) { cnInput.focus(); cnInput.reportValidity(); return; }
    const cn = cnInput.value.trim();
    const type = certType();
    const keySize = parseInt(document.querySelector('input[name="keySize"]:checked').value, 10);
    const sans = sanList.slice();
    // A hostname-like CN is also needed as a SAN: clients only check SANs.
    if (needsAddress(type) && !sans.some((s) => ['DNS', 'IP'].includes(sanType(s))) && /^[A-Za-z0-9.-]+$/.test(cn) && /[.\-]/.test(cn)) {
      sans.push(/^\d{1,3}(\.\d{1,3}){3}$/.test(cn) ? 'IP:' + cn : 'DNS:' + cn);
    }
    if (needsAddress(type) && !sans.some((s) => ['DNS', 'IP'].includes(sanType(s)))) {
      showCLAlert('A server certificate needs at least one DNS name or IP address under Subject Alternative Names.', 'error');
      sanInputEl.focus();
      return;
    }

    const subject = {
      cn,
      org: document.getElementById('org').value.trim(),
      ou: document.getElementById('ou').value.trim(),
      country: document.getElementById('country').value.trim(),
      state: document.getElementById('state').value.trim(),
      city: document.getElementById('city').value.trim(),
      email: document.getElementById('email').value.trim(),
    };

    generateBtn.disabled = true;
    generateBtn.innerHTML = `<span class="spinner-border spinner-border-sm me-2" role="status"></span>Generating ${keySize}-bit key…`;
    outputPlaceholder.style.display = 'none';
    document.getElementById('outputContent').style.display = 'none';

    try {
      const keypair = await window.CertLib.generateKeyPair(keySize, (msg) => { generateBtn.textContent = msg; });
      const csr = window.CertLib.buildCSR(keypair, subject, sans);
      const privKeyPem = forge.pki.privateKeyToPem(keypair.privateKey);
      const csrPem = forge.pki.certificationRequestToPem(csr);
      const slug = window.CertLib.slugify(cn);

      document.getElementById('outPrivKey').value = privKeyPem;
      document.getElementById('outCSR').value = csrPem;
      document.getElementById('outCN').textContent = cn;
      document.getElementById('submitCsrHidden').value = csrPem;
      document.getElementById('submitCertType').value = type;

      if (sans.length) {
        document.getElementById('outSans').innerHTML = sans.map((s) => `<span class="san-chip-sm">${esc(s)}</span>`).join('');
        document.getElementById('sanPreviewRow').style.display = '';
      } else {
        document.getElementById('sanPreviewRow').style.display = 'none';
      }

      window.CertLib.setDownloadLink(document.getElementById('dlPrivKey'), privKeyPem, slug + '.key');
      window.CertLib.setDownloadLink(document.getElementById('dlCSR'), csrPem, slug + '.csr');

      document.getElementById('outputContent').style.display = '';
      document.getElementById('submitSection').style.display = '';
      document.getElementById('submitSuccess').style.display = 'none';
      document.getElementById('submitToCA').style.display = '';
      document.getElementById('outputPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (err) {
      outputPlaceholder.style.display = '';
      console.error(err);
      showCLAlert('Generation failed: ' + (err.message || err), 'error');
    } finally {
      generateBtn.disabled = false;
      generateBtn.innerHTML = '<i class="bi bi-arrow-repeat me-2"></i>Regenerate';
    }
  });

  // ── Copy helper ────────────────────────────────────────────────
  window.copyField = function (id, btn) {
    const label = id === 'outPrivKey' ? 'Private key' : 'CSR';
    navigator.clipboard.writeText(document.getElementById(id).value).then(() => {
      const orig = btn.innerHTML;
      btn.innerHTML = '<i class="bi bi-check"></i>';
      setTimeout(() => { btn.innerHTML = orig; }, 1600);
      showCLToast(label + ' copied to clipboard.', 'success', 2500);
    }).catch(() => showCLToast('Copy failed — please select and copy manually.', 'warning'));
  };

  // ── Submit to the CA ───────────────────────────────────────────
  document.getElementById('submitToCA').addEventListener('submit', async (e) => {
    e.preventDefault();
    const csrPem = document.getElementById('submitCsrHidden').value;
    if (!csrPem) return;
    const cn = document.getElementById('outCN').textContent;
    const fd = new FormData(e.target);
    fd.append('csr_file', new Blob([csrPem], { type: 'application/x-pem-file' }), window.CertLib.slugify(cn) + '.csr');

    const btn = e.target.querySelector('button[type=submit]');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Submitting…';
    const resetBtn = () => { btn.disabled = false; btn.innerHTML = '<i class="bi bi-send me-2"></i>Submit to CA'; };

    try {
      const resp = await fetch('/submit', { method: 'POST', body: fd, headers: { Accept: 'application/json' } });
      const data = await resp.json();
      if (resp.ok && data.tracking_id) {
        showCLToast('CSR submitted — awaiting CA review.', 'success', 4000);
        e.target.style.display = 'none';
        const s = document.getElementById('submitSuccess');
        s.innerHTML = `
          <div class="alert alert-success border-0 mb-0">
            <h6 class="fw-bold mb-2"><i class="bi bi-check-circle-fill me-2"></i>Submitted!</h6>
            <p class="mb-1 small">CSR for <strong>${esc(data.common_name)}</strong> is pending review.</p>
            <p class="mb-1 small">Tracking ID: <code class="user-select-all">${esc(data.tracking_id)}</code></p>
            <p class="mb-3 small">Keep the <strong>.key</strong> file you downloaded: it is needed to use the certificate
              and to build a .p12 bundle once it's issued. It is not stored anywhere else.</p>
            <a href="/status?id=${encodeURIComponent(data.tracking_id)}" class="btn btn-sm btn-success">
              <i class="bi bi-search me-1"></i>Check Status
            </a>
          </div>`;
        s.style.display = '';
      } else {
        showCLAlert(data.error || 'Submission failed. Please try again.', 'error');
        resetBtn();
      }
    } catch (err) {
      showCLAlert('Submission failed: ' + err.message, 'error');
      resetBtn();
    }
  });

  // Renewal (/generate?renew=<tracking id>): start from the current certificate's values.
  const renewEl = document.getElementById('renewData');
  if (renewEl) {
    const r = JSON.parse(renewEl.textContent);
    const typeEl = document.querySelector(`input[name="certType"][value="${r.cert_type}"]`);
    if (typeEl) { typeEl.checked = true; typeEl.dispatchEvent(new Event('change', { bubbles: true })); }
    document.getElementById('cn').value = r.cn;
    r.sans.forEach(addSan);
    const fields = { org: r.org, ou: r.ou, country: r.country, state: r.state, city: r.city, email: r.email };
    let hasOrg = false;
    Object.entries(fields).forEach(([id, v]) => { if (v) { document.getElementById(id).value = v; hasOrg = true; } });
    if (hasOrg) document.getElementById('orgDetails').classList.add('show');
    const validity = document.querySelector('#submitToCA select[name="validity_days"]');
    if (validity) validity.value = String(r.validity);
    const purpose = document.querySelector('#submitToCA textarea[name="purpose"]');
    if (purpose && !purpose.value) purpose.value = r.purpose;
  }
})();
