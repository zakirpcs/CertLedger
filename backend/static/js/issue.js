// Admin "Issue Certificate": key and CSR made in this browser, signed at once
// by the server, results downloaded from here.
(function () {
  'use strict';
  const L = window.CertLib;
  const $ = (id) => document.getElementById(id);
  const form = $('issueForm');
  const errEl = $('issueError');
  const fail = (msg) => { errEl.textContent = msg; return false; };

  const HINTS = {
    server: ['The hostname clients connect to, e.g. api.example.com.', 'Every DNS name and IP clients use to reach it: at least one. The Common Name is added if it looks like a hostname.'],
    client: ['Who the certificate identifies: a person (Jane Smith), device or service (billing-service).', 'Optional: an email (jane@example.com), DNS name or URI identity for the client.'],
    both: ['The service\u2019s hostname, e.g. billing.internal.example.com.', 'Every DNS name and IP the service is reached at: at least one.'],
  };
  const type = () => form.querySelector('input[name="cert_type"]:checked').value;
  const needsAddress = (t) => t === 'server' || t === 'both';
  function syncHints() {
    const [cn, sans] = HINTS[type()];
    $('iCnHint').textContent = cn;
    $('iSansHint').textContent = sans;
    $('iTypeDesc').textContent = form.querySelector('input[name="cert_type"]:checked').dataset.desc || '';
  }
  form.querySelectorAll('input[name="cert_type"]').forEach((el) => el.addEventListener('change', syncHints));
  syncHints();
  form.addEventListener('input', () => fail(''));

  // Linked to a portal account: name, email and department come from it.
  const userSel = $('iUser');
  userSel.addEventListener('change', () => {
    const opt = userSel.selectedOptions[0];
    const linked = !!userSel.value;
    $('iName').value = linked ? opt.dataset.name : '';
    $('iEmail').value = linked ? opt.dataset.email : '';
    if (linked && !$('iDept').value) $('iDept').value = opt.dataset.dept;
    $('iName').readOnly = $('iEmail').readOnly = linked;
  });

  // Renewal (/admin/issue?renew=<id>): start from the current certificate's values.
  const renewEl = document.getElementById('renewData');
  const renew = renewEl ? JSON.parse(renewEl.textContent) : null;
  if (renew) {
    const typeEl = form.querySelector(`input[name="cert_type"][value="${renew.cert_type}"]`);
    if (typeEl) { typeEl.checked = true; typeEl.dispatchEvent(new Event('change', { bubbles: true })); }
    $('iCn').value = renew.cn;
    $('iSans').value = renew.sans.join(', ');
    if (renew.user_id && userSel.querySelector(`option[value="${renew.user_id}"]`)) {
      userSel.value = String(renew.user_id); userSel.dispatchEvent(new Event('change'));
    } else {
      $('iName').value = renew.requester_name; $('iEmail').value = renew.requester_email;
    }
    $('iDept').value = renew.department || renew.ou || '';
    $('iOrg').value = renew.org || '';
    $('iPurpose').value = renew.purpose;
    $('iValidity').value = String(renew.validity);
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    fail('');
    const t = type();
    const cn = $('iCn').value.trim();
    const name = $('iName').value.trim();
    const email = $('iEmail').value.trim();
    const pass = $('iP12Pass').value;
    if (!cn) { $('iCn').focus(); return fail('Enter a Common Name.'); }
    if (!name || !email || !$('iEmail').checkValidity()) return fail('Enter who the certificate is issued to: a name and a valid email.');
    if (pass && pass.length < 8) return fail('Use a .p12 password of at least 8 characters, or leave both empty.');
    if (pass !== $('iP12Pass2').value) return fail('The .p12 passwords don\u2019t match.');

    const sans = [];
    $('iSans').value.split(/[\s,]+/).map(L.normalizeSan).forEach((s) => { if (s && !sans.includes(s)) sans.push(s); });
    const hasAddress = () => sans.some((s) => ['DNS', 'IP'].includes(L.sanType(s)));
    if (needsAddress(t) && !hasAddress() && /^[A-Za-z0-9.-]+$/.test(cn) && /[.\-]/.test(cn)) {
      sans.push(/^\d{1,3}(\.\d{1,3}){3}$/.test(cn) ? 'IP:' + cn : 'DNS:' + cn);
    }
    if (needsAddress(t) && !hasAddress()) { $('iSans').focus(); return fail('A server certificate needs at least one DNS name or IP address.'); }

    const btn = $('issueBtn');
    const label = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Generating key…';
    try {
      const keypair = await L.generateKeyPair(parseInt($('iKey').value, 10));
      const csr = L.buildCSR(keypair, { cn, org: $('iOrg').value.trim(), ou: $('iDept').value.trim() }, sans);
      btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Signing…';
      const resp = await fetch('/admin/issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          csr_pem: forge.pki.certificationRequestToPem(csr), cert_type: t,
          user_id: userSel.value ? parseInt(userSel.value, 10) : null,
          requester_name: name, requester_email: email,
          requester_department: $('iDept').value.trim(), purpose: $('iPurpose').value.trim(),
          validity_days: parseInt($('iValidity').value, 10),
          renews: renew ? renew.id : null,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) throw new Error(data.error || data.detail || `The server answered HTTP ${resp.status}`);

      const keyPem = forge.pki.privateKeyToPem(keypair.privateKey);
      const slug = L.slugify(cn);
      L.setDownloadLink($('dlKey'), keyPem, slug + '.key');
      L.setDownloadLink($('dlCrt'), data.certificate_pem, slug + '.crt');
      L.setDownloadLink($('dlChain'), data.certificate_pem.trim() + '\n' + data.ca_pem, slug + '.fullchain.pem');
      $('dlP12').hidden = !pass;
      if (pass) {
        L.setDownloadLink($('dlP12'), L.makeP12({ keyPem, certPem: data.certificate_pem, caPem: data.ca_pem, password: pass, friendlyName: cn }),
          slug + '.p12', 'application/x-pkcs12');
      }
      const typeLabel = { server: 'Server', client: 'Client', both: 'Server + Client' }[data.cert_type];
      $('issueSummary').innerHTML = [
        ['Common Name', L.esc(data.common_name)], ['Type', L.esc(typeLabel)], ['Serial', `<code>${L.esc(data.serial)}</code>`],
        ['Expires', L.esc(new Date(data.expires_at).toISOString().slice(0, 10))],
        ['SANs', sans.length ? sans.map((s) => `<code>${L.esc(s)}</code>`).join(' ') : '—'],
      ].map(([k, v]) => `<dt class="col-4 text-muted fw-normal">${k}</dt><dd class="col-8">${v}</dd>`).join('');
      $('issueRecord').href = `/admin/certificate/${encodeURIComponent(data.id)}`;
      $('issueResult').hidden = false;
      $('issueHelp').hidden = true;
      $('iP12Pass').value = ''; $('iP12Pass2').value = '';
      showCLToast(`Issued ${typeLabel.toLowerCase()} certificate for ${data.common_name}`, 'success', 4000);
      $('issueResult').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (err) {
      fail(err.message || String(err));
    } finally {
      btn.disabled = false;
      btn.innerHTML = label;
    }
  });
})();
