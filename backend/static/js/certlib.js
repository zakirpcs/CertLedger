// CertLib: browser-side key, CSR and PKCS#12 helpers shared by the portal and
// the admin pages. Private keys are made and used only in this browser; they
// are never sent to the server.
(function () {
  'use strict';

  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  // ── SANs ─────────────────────────────────────────────────────
  // Accepts "DNS:x", "IP:x", "email:x", "URI:x" or a bare value, which is
  // treated as an IP, an email (has @), a URI (has ://) or a DNS name.
  function normalizeSan(raw) {
    raw = String(raw || '').trim().replace(/^,+|,+$/g, '');
    if (!raw) return null;
    const m = raw.match(/^(DNS|IP|email|URI):(.+)$/i);
    if (m) return `${m[1].toUpperCase() === 'EMAIL' ? 'email' : m[1].toUpperCase()}:${m[2].trim()}`;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(raw)) return 'IP:' + raw;
    if (raw.includes('://')) return 'URI:' + raw;
    if (raw.includes('@')) return 'email:' + raw;
    return 'DNS:' + raw;
  }
  const sanType = (s) => s.split(':')[0];
  const sanValue = (s) => s.slice(s.indexOf(':') + 1);

  // ── Key generation: Web Crypto when available, forge otherwise ──
  const hasWebCrypto = !!(window.crypto && window.crypto.subtle);

  function b64urlToBigInt(b64url) {
    const raw = atob(b64url.replace(/-/g, '+').replace(/_/g, '/'));
    let hex = '';
    for (let i = 0; i < raw.length; i++) hex += raw.charCodeAt(i).toString(16).padStart(2, '0');
    return new forge.jsbn.BigInteger(hex, 16);
  }

  async function viaWebCrypto(bits) {
    const pair = await window.crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true, ['sign', 'verify']);
    const j = await window.crypto.subtle.exportKey('jwk', pair.privateKey);
    const [n, e, d, p, q, dp, dq, qi] = [j.n, j.e, j.d, j.p, j.q, j.dp, j.dq, j.qi].map(b64urlToBigInt);
    return { privateKey: forge.pki.rsa.setPrivateKey(n, e, d, p, q, dp, dq, qi), publicKey: forge.pki.rsa.setPublicKey(n, e) };
  }

  function viaForge(bits) {
    // setTimeout lets the page show its busy state before the synchronous work.
    return new Promise((resolve, reject) => setTimeout(() => {
      try { resolve(forge.pki.rsa.generateKeyPair({ bits, workers: 0 })); } catch (e) { reject(e); }
    }, 60));
  }

  async function generateKeyPair(bits, onSlow) {
    if (hasWebCrypto) return viaWebCrypto(bits);
    if (onSlow) onSlow(`Generating ${bits}-bit key (this may take a few seconds)…`);
    return viaForge(bits);
  }

  // ── CSR ──────────────────────────────────────────────────────
  function buildCSR(keypair, subject, sans) {
    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = keypair.publicKey;
    const attrs = [];
    const add = (name, value) => { if (value) attrs.push({ name, value }); };
    add('commonName', subject.cn);
    add('organizationName', subject.org);
    add('organizationalUnitName', subject.ou);
    add('countryName', subject.country ? subject.country.slice(0, 2).toUpperCase() : '');
    add('stateOrProvinceName', subject.state);
    add('localityName', subject.city);
    add('emailAddress', subject.email);
    csr.setSubject(attrs);
    if (sans.length) {
      const altNames = sans.map((s) => {
        const v = sanValue(s);
        switch (sanType(s)) {
          case 'IP': return { type: 7, ip: v };
          case 'email': return { type: 1, value: v };
          case 'URI': return { type: 6, value: v };
          default: return { type: 2, value: v };
        }
      });
      csr.setAttributes([{ name: 'extensionRequest', extensions: [{ name: 'subjectAltName', altNames }] }]);
    }
    csr.sign(keypair.privateKey, forge.md.sha256.create());
    return csr;
  }

  // ── PKCS#12 (.p12 / .pfx) ────────────────────────────────────
  // Bundles the key, the certificate and the CA for importing into Windows,
  // macOS, browsers or tools. 3DES/SHA-1 is the encryption every OS and
  // OpenSSL version can import.
  function makeP12({ keyPem, certPem, caPem, password, friendlyName }) {
    let key, cert;
    try { key = forge.pki.privateKeyFromPem(keyPem); } catch (e) {
      throw new Error('That file is not an unencrypted PEM private key (it should start with -----BEGIN RSA PRIVATE KEY----- or -----BEGIN PRIVATE KEY-----).');
    }
    try { cert = forge.pki.certificateFromPem(certPem); } catch (e) { throw new Error('The certificate could not be read.'); }
    if (!cert.publicKey.n || key.n.compareTo(cert.publicKey.n) !== 0) {
      throw new Error('This private key does not belong to this certificate. Choose the .key file that was generated together with its CSR.');
    }
    const chain = [cert];
    if (caPem) chain.push(forge.pki.certificateFromPem(caPem));
    const asn1 = forge.pkcs12.toPkcs12Asn1(key, chain, password, { algorithm: '3des', friendlyName: friendlyName || undefined });
    const der = forge.asn1.toDer(asn1).getBytes();
    const bytes = new Uint8Array(der.length);
    for (let i = 0; i < der.length; i++) bytes[i] = der.charCodeAt(i);
    return new Blob([bytes], { type: 'application/x-pkcs12' });
  }

  // ── Downloads ────────────────────────────────────────────────
  function slugify(s) { return String(s || 'certificate').replace(/[^a-zA-Z0-9._-]/g, '_').replace(/_+/g, '_'); }

  function download(content, filename, type) {
    const blob = content instanceof Blob ? content : new Blob([content], { type: type || 'application/x-pem-file' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function setDownloadLink(el, content, filename, type) {
    if (el._objectUrl) URL.revokeObjectURL(el._objectUrl);
    el._objectUrl = URL.createObjectURL(content instanceof Blob ? content : new Blob([content], { type: type || 'application/x-pem-file' }));
    el.href = el._objectUrl;
    el.download = filename;
  }

  function readFile(file) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result));
      r.onerror = () => reject(new Error('The file could not be read.'));
      r.readAsText(file);
    });
  }

  window.CertLib = { esc, normalizeSan, sanType, sanValue, hasWebCrypto, generateKeyPair, buildCSR, makeP12, slugify, download, setDownloadLink, readFile };
})();
