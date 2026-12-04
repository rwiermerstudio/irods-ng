"""Filesystem layout shared by the packages and the images (see design section 5).

Every path can be moved under a prefix with YODA_ROOT, which the tests use."""
import os

ROOT = os.environ.get("YODA_ROOT", "")


def p(path: str) -> str:
    return ROOT + path


ETC = p("/etc/yoda")
SECRETS = os.environ.get("YODA_SECRETS_DIR", p("/etc/yoda/secrets"))
GENERATED = p("/etc/yoda/generated")
RULESET_ROOT = p("/usr/share/yoda/ruleset")
PORTAL_ROOT = p("/usr/share/yoda/portal")
CONTENT_DIRS = [p("/usr/share/yoda/content"), p("/etc/yoda/content")]
THEME_DIRS = [p("/usr/share/yoda/portal/themes"), p("/usr/share/yoda/themes"), p("/etc/yoda/themes")]
VAR = p("/var/lib/yoda")
PORTAL_VAR = p("/var/lib/yoda/portal")
RULESET_VAR = p("/var/lib/yoda/ruleset")
