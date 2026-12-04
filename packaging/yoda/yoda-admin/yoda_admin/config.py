"""Load, merge and validate /etc/yoda/yoda.yml.

One file (plus drop-ins in yoda.d/) configures every Yoda core component. The
renderer (render.py) turns it into the files the unchanged upstream code reads.
Secrets are never in this file: they are read from SECRETS_DIR (see secrets.py).
"""
from __future__ import annotations

import ast
import copy
import glob
import os
from typing import Any, Dict, List, Optional

import yaml

ETC = os.environ.get("YODA_ETC", "/etc/yoda")
CONFIG_VERSION = 1

ENVIRONMENTS = ("development", "testing", "acceptance", "production")
AUTH_SCHEMES = ("pam_password", "native")

# The schema: section -> key -> (type, default). `None` default with type means optional.
# Types: str, int, bool, list, dict. Unknown keys are errors.
SCHEMA: Dict[str, Dict[str, tuple]] = {
    "zone": {
        "name": (str, "tempZone"),
        "host": (str, "localhost"),
        "port": (int, 1247),
        "default_resource": (str, "irodsResc"),
        "replication_resources": (list, ["irodsRescRepl"]),
        "research_resource": (str, None),
        "vault_resource": (str, None),
        "auth_scheme": (str, "pam_password"),
        "ca_certificate_file": (str, None),  # default: the distro CA bundle
        "ssl_verify_server": (str, "cert"),
        "service_account": (str, "irods"),
    },
    "urls": {
        "portal": (str, "portal.yoda.test"),
        "davrods": (str, "data.yoda.test"),
        "davrods_anonymous": (str, None),
        "public": (str, "public.yoda.test"),
        "eus": (str, None),
        "eus_port": (int, 8443),
    },
    "instance": {
        "name": (str, "yoda"),
        "prefix": (str, "YODA"),
        "datacite_prefix": (str, ""),
        "random_id_length": (int, 6),
    },
    "features": {
        "research": (bool, True),
        "deposit": (bool, False),
        "datarequest": (bool, False),
        "open_search": (bool, False),
        "tokens": (bool, False),
        "sram": (bool, False),
        "revisions": (bool, True),
        "async_checksum": (bool, True),
        "notifications": (bool, True),
        "portal_caching": (bool, False),
    },
    "portal": {
        "title": (str, "Yoda Portal"),
        "theme": (str, "uu"),
        "theme_mapping": (dict, {"uu": "Utrecht University - default"}),
        "listen": (str, "0.0.0.0:8080"),
        "trusted_proxies": (list, ["127.0.0.1"]),
        "threads": (int, 15),
        "session_lifetime": (int, 1800),
        "session_cookie_samesite": (str, "Strict"),
        "upload_part_files": (bool, True),
        "log_api_call_duration": (bool, False),
        "token_lifetime": (int, 72),
        "datarequest_help_contact_name": (str, ""),
        "datarequest_help_contact_email": (str, ""),
        "oidc": (dict, None),
    },
    "content": {
        "default_schema": (str, "default-3"),
        # name -> {active: bool}. Empty means: every schema the ruleset ships, active.
        "schemas": (dict, {}),
    },
    "jobs": {
        "revision_strategy": (str, "B"),
        "replication_batch_size": (int, 1000),
        "revision_batch_size": (int, 1000),
        "revision_cleanup": (bool, True),
        "data_package_archive": (bool, False),
        "inactivity_notification": (bool, False),
    },
    # Escape hatch: any rules_uu.cfg key, validated against the installed ruleset.
    "ruleset": {},
}

TOP_LEVEL = {"version": int, "environment": str, "text_file_extensions": list}
TOP_DEFAULTS = {"version": CONFIG_VERSION, "environment": "production",
                "text_file_extensions": ["txt", "csv", "json", "md", "py", "r", "sh", "xml", "yaml"]}


class ConfigError(Exception):
    def __init__(self, errors: List[str]):
        super().__init__("\n".join(errors))
        self.errors = errors


def _deep_merge(base: Dict[str, Any], over: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict) and k not in ("theme_mapping", "schemas"):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def config_files(etc: str = ETC) -> List[str]:
    files = []
    main = os.path.join(etc, "yoda.yml")
    if os.path.exists(main):
        files.append(main)
    files += sorted(glob.glob(os.path.join(etc, "yoda.d", "*.yml")))
    return files


def env_overrides(environ=os.environ) -> Dict[str, Any]:
    """YODA__SECTION__KEY=value -> {section: {key: value}} (values parsed as YAML)."""
    out: Dict[str, Any] = {}
    for name, raw in environ.items():
        if not name.startswith("YODA__"):
            continue
        parts = [p.lower() for p in name[len("YODA__"):].split("__") if p]
        if not parts:
            continue
        node = out
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = yaml.safe_load(raw) if raw != "" else ""
    return out


def load(etc: str = ETC, use_env: bool = True) -> Dict[str, Any]:
    merged: Dict[str, Any] = {}
    for f in config_files(etc):
        with open(f) as fh:
            data = yaml.safe_load(fh) or {}
        if not isinstance(data, dict):
            raise ConfigError([f"{f}: top level must be a mapping"])
        merged = _deep_merge(merged, data)
    if use_env:
        merged = _deep_merge(merged, env_overrides())
    return merged


def with_defaults(cfg: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(TOP_DEFAULTS)
    for k in TOP_LEVEL:
        if k in cfg:
            out[k] = cfg[k]
    for section, keys in SCHEMA.items():
        given = cfg.get(section) or {}
        sec = {k: copy.deepcopy(d) for k, (_t, d) in keys.items()}
        sec.update(copy.deepcopy(given))
        out[section] = sec
    z = out["zone"]
    z["research_resource"] = z["research_resource"] or z["default_resource"]
    z["vault_resource"] = z["vault_resource"] or z["default_resource"]
    if not z["ca_certificate_file"]:
        z["ca_certificate_file"] = next((f for f in DISTRO_CA_BUNDLES if os.path.exists(f)), DISTRO_CA_BUNDLES[0])
    return out


DISTRO_CA_BUNDLES = ["/etc/ssl/certs/ca-certificates.crt",  # Debian, Ubuntu
                     "/etc/pki/tls/certs/ca-bundle.crt"]     # EL


def _typecheck(path: str, value: Any, typ: type) -> Optional[str]:
    if value is None:
        return None
    if typ is int and isinstance(value, bool):
        return f"{path}: expected integer, got boolean"
    if not isinstance(value, typ):
        return f"{path}: expected {typ.__name__}, got {type(value).__name__}"
    return None


# Keys that hold secrets must never appear in yoda.yml.
SECRET_KEYS = {"smtp_password", "datacite_password", "eus_api_secret", "sram_api_key",
               "token_database_password", "flask_secret_key", "oidc_client_secret",
               "sram_oidc_client_secret", "client_secret", "password"}


def ruleset_options(ruleset_root: str) -> Dict[str, Any]:
    """Valid rules_uu.cfg keys and their default values, read from the *installed*
    ruleset's util/config.py without importing it (it needs the iRODS rule engine).
    This keeps validation in step with whatever ruleset version is installed."""
    path = os.path.join(ruleset_root, "util", "config.py")
    with open(path) as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_get_default_values":
            for stmt in ast.walk(node):
                if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Dict):
                    keys = [ast.literal_eval(k) for k in stmt.value.keys]
                    vals = []
                    for v in stmt.value.values:
                        try:
                            vals.append(ast.literal_eval(v))
                        except ValueError:
                            vals.append(None)
                    return dict(zip(keys, vals))
    raise RuntimeError(f"could not find _get_default_values() in {path}")


def validate(cfg: Dict[str, Any], ruleset_root: Optional[str] = None) -> List[str]:
    """Return a list of error strings; empty means valid. `cfg` is the raw merged config."""
    errors: List[str] = []
    for k in cfg:
        if k not in TOP_LEVEL and k not in SCHEMA:
            errors.append(f"{k}: unknown top-level key")
    for k, t in TOP_LEVEL.items():
        if k in cfg:
            e = _typecheck(k, cfg[k], t)
            if e:
                errors.append(e)
    if cfg.get("version", CONFIG_VERSION) != CONFIG_VERSION:
        errors.append(f"version: this yoda-admin reads config version {CONFIG_VERSION}, file has {cfg.get('version')}")
    if cfg.get("environment", "production") not in ENVIRONMENTS:
        errors.append(f"environment: must be one of {', '.join(ENVIRONMENTS)}")

    for section, keys in SCHEMA.items():
        given = cfg.get(section)
        if given is None:
            continue
        if not isinstance(given, dict):
            errors.append(f"{section}: must be a mapping")
            continue
        if section == "ruleset":
            continue
        for k, v in given.items():
            if k not in keys:
                errors.append(f"{section}.{k}: unknown key")
                continue
            e = _typecheck(f"{section}.{k}", v, keys[k][0])
            if e:
                errors.append(e)

    full = with_defaults(cfg)
    if full["zone"]["auth_scheme"] not in AUTH_SCHEMES:
        errors.append(f"zone.auth_scheme: must be one of {', '.join(AUTH_SCHEMES)}")
    if full["portal"]["session_cookie_samesite"] not in ("Strict", "Lax"):
        errors.append("portal.session_cookie_samesite: must be Strict or Lax")
    oidc = full["portal"].get("oidc") or {}
    if any(k in SECRET_KEYS for k in oidc):
        errors.append("portal.oidc: put the client secret in the secrets directory, not in yoda.yml")

    rs = cfg.get("ruleset") or {}
    for k in rs:
        if k in SECRET_KEYS:
            errors.append(f"ruleset.{k}: secrets belong in the secrets directory (/etc/yoda/secrets/{k}), not in yoda.yml")
    if ruleset_root and os.path.exists(os.path.join(ruleset_root, "util", "config.py")):
        opts = ruleset_options(ruleset_root)
        for k, v in rs.items():
            if k in SECRET_KEYS:
                continue
            if k not in opts:
                errors.append(f"ruleset.{k}: not an option of the installed ruleset")
                continue
            d = opts[k]
            if isinstance(d, bool) and not isinstance(v, bool):
                errors.append(f"ruleset.{k}: expected boolean")
            elif isinstance(d, list) and not isinstance(v, (list, str)):
                errors.append(f"ruleset.{k}: expected list")
            elif isinstance(d, int) and not isinstance(d, bool) and (isinstance(v, bool) or not isinstance(v, int)):
                errors.append(f"ruleset.{k}: expected integer")
    return errors
