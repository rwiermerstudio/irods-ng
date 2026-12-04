# Installed by the yoda-ruleset package. Loaded by the iRODS Python rule engine.
import site
import sys

# addsitedir (not sys.path.insert) so the .pth files of the vendored packages are
# processed: setuptools' distutils shim, which redis 3.5 needs on Python 3.12, is one.
site.addsitedir("/usr/lib/yoda/ruleset/site-packages")
if "/etc/yoda/rules.d" not in sys.path:
    sys.path.append("/etc/yoda/rules.d")

from rules_uu import *  # noqa: E402,F401,F403  the Yoda ruleset

# Site extension point: a module `yoda_site` in /etc/yoda/rules.d is loaded after the
# core rules, so it can add rules and wrap documented hook points. It is never
# overwritten by an upgrade.
try:
    from yoda_site import *  # noqa: F401,F403
except ImportError:
    pass
