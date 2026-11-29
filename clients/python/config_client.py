"""Config Server client. Single file, standard library only, Python 3.8+.

    from config_client import ConfigClient

    config = ConfigClient("https://config.example.com", os.environ["CONFIG_TOKEN"])
    currency = config.get("billing", "currency", default="USD")

HTTPS certificates are always verified. Values are cached in memory only and
are never written to disk.

Application settings on the server:
    Encrypt responses on: pass response_key=os.environ["CONFIG_RESPONSE_KEY"]
        (needs the "cryptography" package)
    Allow plain HTTP (test environments): an http:// URL also needs allow_http=True.
"""

import base64
import copy
import json
import os
import re
import ssl
import time
import http.client
import urllib.error
import urllib.parse
import urllib.request

__all__ = ["ConfigClient", "ConfigError"]

_MISSING = object()


class ConfigError(Exception):
    """A request failed. ``status`` is the HTTP status, or None if the server
    could not be reached."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # Following a redirect could send the token to another host.
    def redirect_request(self, *args, **kwargs):
        return None


class ConfigClient:
    def __init__(self, base_url, token, ca_file=None, timeout=5.0, cache_ttl=60.0,
                 max_stale=3600.0, on_stale=None, allow_http=False, response_key=None):
        """
        base_url   https URL of the server
        token      API token (cfg_...)
        ca_file    CA certificate to trust, for private or self-signed CAs
        timeout    seconds per request
        cache_ttl  seconds a response is reused without asking the server
        max_stale  seconds past cache_ttl a cached response may still be used
                   while the server is unreachable (0 disables)
        on_stale   optional callback(ConfigError) when stale data is served
        allow_http permit an http:// URL (test environments only)
        response_key  cfgk_... key, for "encrypted response" applications
        """
        scheme = urllib.parse.urlsplit(base_url).scheme
        if scheme != "https" and not (allow_http is True and scheme == "http"):
            raise ValueError("base_url must start with https:// (http:// needs allow_http=True)")
        if not token:
            raise ValueError("token is required")
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context), _NoRedirect())
        self._base = base_url.rstrip("/") + "/api/v1"
        self._token = token
        self._timeout = timeout
        self._ttl = cache_ttl
        self._max_stale = max_stale
        self._on_stale = on_stale
        self._cache = {}  # path -> (fetched_at, etag, data)
        self._cipher = self._load_cipher(response_key) if response_key else None

    def __repr__(self):
        return "ConfigClient(%r)" % self._base

    # ---- reading ----
    def get_all(self):
        """{module: {key: value}} for every module the token may read."""
        return self._cached("/config")["modules"]

    def get_module(self, module):
        """{key: value} for one module."""
        return self._cached("/config/" + self._segment(module))["values"]

    def get(self, module, key, default=_MISSING):
        """One value. Returns ``default`` (if given) when it does not exist."""
        try:
            values = self.get_module(module)
        except ConfigError as err:
            if err.status == 404 and default is not _MISSING:
                return default
            raise
        if key in values:
            return values[key]
        if default is not _MISSING:
            return default
        raise ConfigError("Key '%s' not found in module '%s'" % (key, module), 404)

    # ---- writing (needs a token with write permission) ----
    def set(self, module, key, value, secret=None, expected_version=None):
        """Create or update a key. ``expected_version`` (0 = must not exist)
        makes the call fail with status 409 if someone else changed it."""
        body = {"value": value}
        if secret is not None:
            body["secret"] = secret
        if expected_version is not None:
            body["expectedVersion"] = expected_version
        return self._write("PUT", module, key, body)

    def delete(self, module, key):
        return self._write("DELETE", module, key, None)

    def clear_cache(self):
        self._cache.clear()

    # ---- internals ----
    @staticmethod
    def _load_cipher(response_key):
        match = re.fullmatch(r"cfgk_([A-Za-z0-9_-]{43})", response_key)
        if not match:
            raise ValueError("response_key must look like cfgk_...")
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            raise ImportError("encrypted responses need: pip install cryptography") from None
        return AESGCM(base64.urlsafe_b64decode(match.group(1) + "="))

    def _open(self, envelope, method, path, nonce):
        """Decrypts a response, or fails if it is altered, readable or for another request."""
        if self._cipher is None:
            if isinstance(envelope, dict) and envelope.get("encrypted") is True:
                raise ConfigError("This application returns encrypted responses: set response_key", 422)
            return envelope
        try:
            iv = base64.b64decode(envelope["iv"], validate=True)
            tag = base64.b64decode(envelope["tag"], validate=True)
            data = base64.b64decode(envelope["data"], validate=True)
            if envelope["alg"] != "A256GCM" or len(iv) != 12 or len(tag) != 16:
                raise ValueError("unexpected format")
            context = "config-response-v1\n%s\n%s\n%s" % (method, path, nonce)
            return json.loads(self._cipher.decrypt(iv, data + tag, context.encode("utf-8")))
        except Exception:
            raise ConfigError("Cannot decrypt the response: check response_key and the "
                              "application settings", 422) from None

    @staticmethod
    def _segment(name):
        if not isinstance(name, str) or name in ("", ".", ".."):
            raise ValueError("invalid module or key name")
        return urllib.parse.quote(name, safe="")

    def _write(self, method, module, key, body):
        path = "/config/%s/%s" % (self._segment(module), self._segment(key))
        try:
            return self._send(method, path, body)[2]
        finally:
            self.clear_cache()

    def _cached(self, path):
        entry = self._cache.get(path)
        age = time.monotonic() - entry[0] if entry else None
        if entry and age < self._ttl:
            return copy.deepcopy(entry[2])
        try:
            status, etag, data = self._send("GET", path, etag=entry[1] if entry else None)
        except ConfigError as err:
            temporary = err.status is None or err.status == 429 or err.status >= 500
            if temporary and entry and age < self._ttl + self._max_stale:
                if self._on_stale:
                    self._on_stale(err)
                return copy.deepcopy(entry[2])
            if err.status == 401:
                self.clear_cache()  # revoked or expired: forget everything
            else:
                self._cache.pop(path, None)
            raise
        if status == 304:
            etag, data = entry[1], entry[2]
        self._cache[path] = (time.monotonic(), etag, data)
        return copy.deepcopy(data)

    def _send(self, method, path, body=None, etag=None):
        headers = {"Authorization": "Bearer " + self._token, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body, allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if etag:
            headers["If-None-Match"] = etag
        nonce = ""
        if self._cipher is not None:
            nonce = base64.urlsafe_b64encode(os.urandom(16)).decode("ascii").rstrip("=")
            headers["X-Config-Nonce"] = nonce
        request = urllib.request.Request(self._base + path, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                body = self._open(json.loads(response.read()), method, path, nonce)
                return response.status, response.headers.get("ETag"), body
        except urllib.error.HTTPError as err:
            if err.code == 304 and etag:
                return 304, etag, None
            try:
                message = json.loads(err.read())["error"]
            except Exception:
                message = "HTTP %d" % err.code
            raise ConfigError(message, err.code) from None
        except (OSError, http.client.HTTPException) as err:
            raise ConfigError("Cannot reach the config server: %s" % err) from None
        except ValueError:
            raise ConfigError("The config server returned an invalid response", 502) from None
