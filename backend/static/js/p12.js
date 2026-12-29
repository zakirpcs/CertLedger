// Status page: build a .p12 from the issued certificate, the CA and the user's
// own private key file. Everything happens in this browser.
(function () {
  'use strict';
  const form = document.getElementById('p12Form');
  if (!form) return;
  const script = document.currentScript;
  const commonName = script ? script.dataset.commonName : 'certificate';
  const errEl = document.getElementById('p12Error');
  const btn = document.getElementById('p12Btn');
  const fail = (msg) => { errEl.textContent = msg; };

  ['p12Key', 'p12Pass', 'p12Pass2'].forEach((id) => document.getElementById(id).addEventListener('input', () => fail('')));

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    fail('');
    const file = document.getElementById('p12Key').files[0];
    const pass = document.getElementById('p12Pass').value;
    if (!file) return fail('Choose your .key file.');
    if (file.size > 64 * 1024) return fail('That file is too large to be a private key.');
    if (pass.length < 8) return fail('Use a password of at least 8 characters.');
    if (pass !== document.getElementById('p12Pass2').value) return fail('The passwords don\u2019t match.');

    btn.disabled = true;
    const label = btn.innerHTML;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Creating…';
    try {
      const keyPem = await window.CertLib.readFile(file);
      const caResp = await fetch('/ca.crt');
      if (!caResp.ok) throw new Error('The CA certificate could not be loaded.');
      const p12 = window.CertLib.makeP12({
        keyPem,
        certPem: document.getElementById('p12Cert').value,
        caPem: await caResp.text(),
        password: pass,
        friendlyName: commonName,
      });
      window.CertLib.download(p12, window.CertLib.slugify(commonName) + '.p12', 'application/x-pkcs12');
      showCLToast('.p12 bundle created. Import it with the password you chose.', 'success', 4000);
      form.reset();
    } catch (err) {
      fail(err.message || String(err));
    } finally {
      btn.disabled = false;
      btn.innerHTML = label;
    }
  });
})();
