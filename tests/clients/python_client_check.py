import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "clients", "python"))
from config_client import ConfigClient, ConfigError  # noqa: E402

url, token, ca = os.environ["CONFIG_URL"], os.environ["CONFIG_TOKEN"], os.environ["CONFIG_CA"]


def fails(status, fn):
    try:
        fn()
    except ConfigError as err:
        assert err.status == status, (err.status, str(err))
        return
    raise AssertionError("expected failure %s" % status)


client = ConfigClient(url, token, ca_file=ca, cache_ttl=0)
value = {"nested": [1, 2.5, True, None, "ü"]}
client.set("billing", "py.value", value, secret=True, expected_version=0)
fails(409, lambda: client.set("billing", "py.value", 1, expected_version=0))
assert client.get("billing", "py.value") == value

seen = []
original = client._send


def spy(*args, **kwargs):
    result = original(*args, **kwargs)
    seen.append(result[0])
    return result


client._send = spy
assert client.get_module("billing")["py.value"] == value
assert seen == [304], seen
client._send = original
assert client.get_all()["billing"]["py.value"] == value
assert client.get("billing", "absent", default=None) is None
assert client.get("nomodule", "x", default=7) == 7
fails(404, lambda: client.get("billing", "absent"))
fails(403, lambda: ConfigClient(url, os.environ["CONFIG_READ_TOKEN"], ca_file=ca).set("billing", "x", 1))

stale = []
flaky = ConfigClient(url, token, ca_file=ca, cache_ttl=0, on_stale=stale.append)
flaky.get_module("billing")
flaky._base = "https://localhost:1/api/v1"
assert flaky.get_module("billing")["py.value"] == value
assert len(stale) == 1
flaky._max_stale = 0
fails(None, lambda: flaky.get_module("billing"))

# The certificate must be verified: without the private CA the call fails.
fails(None, lambda: ConfigClient(url, token).get_all())

client.delete("billing", "py.value")
fails(401, lambda: ConfigClient(url, token[:-2] + "xx", ca_file=ca).get_all())
try:
    ConfigClient("http://localhost", token)
    raise AssertionError("http accepted")
except ValueError:
    pass

# Encrypted responses over plain HTTP.
http_url, sealed, key = (os.environ[n] for n in ("CONFIG_HTTP_URL", "CONFIG_SEALED_TOKEN", "CONFIG_RESPONSE_KEY"))
try:
    import cryptography  # noqa: F401
except ImportError:
    print("encrypted mode NOT checked: cryptography is not installed")
else:
    opened = ConfigClient(http_url, sealed, allow_http=True, response_key=key, cache_ttl=0)
    assert opened.get("billing", "sealed.value") == ["ü", 1]
    assert opened.get("billing", "sealed.value") == ["ü", 1]  # revalidated
    fails(422, lambda: ConfigClient(http_url, sealed, allow_http=True, response_key="cfgk_" + "A" * 43).get_all())
    print("checked encrypted responses")
fails(422, lambda: ConfigClient(http_url, sealed, allow_http=True).get_all())
fails(403, lambda: ConfigClient(http_url, token, allow_http=True).get_all())  # HTTPS-only app
print("ALL OK")
