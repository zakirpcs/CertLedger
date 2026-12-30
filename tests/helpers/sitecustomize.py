"""Test helper, loaded through PYTHONPATH: requests sessions send the CSRF token
like CertLedger's pages do (cookie cl_csrf -> HMAC with the test SECRET_KEY)."""
import hashlib, hmac, os
try:
    import requests
except ImportError:
    requests = None

SECRET = os.environ.get("CL_TEST_SECRET", "test-secret-key-0123456789abcdef0123456789abcdef")
HOST = "127.0.0.1:18443"

if requests is not None:
    _orig = requests.Session.request

    def _request(self, method, url, *args, **kwargs):
        if method.upper() not in ("GET", "HEAD", "OPTIONS") and HOST in str(url) and not getattr(self, "_no_csrf", False):
            if not self.cookies.get("cl_csrf"):
                _orig(self, "GET", f"https://{HOST}/ca.crt", verify=False)
            seed = self.cookies.get("cl_csrf") or ""
            headers = dict(kwargs.pop("headers", None) or {})
            headers.setdefault("X-CSRF-Token", hmac.new(SECRET.encode(), b"csrf:" + seed.encode(), hashlib.sha256).hexdigest())
            kwargs["headers"] = headers
        return _orig(self, method, url, *args, **kwargs)

    requests.Session.request = _request
