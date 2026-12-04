#!/usr/bin/env python3
"""Render the iRODS provider configuration from /etc/yoda/yoda.yml and the secret files.

Writes /etc/irods/setup_provider.json in the format of setup_irods.py --json_configuration_file
(same content as roles/irods_icat/templates/setup_irods_provider.json.j2 in Yoda v2.1.4).
On a container that is re-created (upgrade), the entrypoint uses its server_config and
service_account_environment parts directly, so the provider is a pure function of
yoda.yml + secrets + the database: nothing from an earlier container is needed.
"""
import json
import os
import sys

sys.path.insert(0, "/usr/lib/yoda/admin")
from yoda_admin import config as cfgmod  # noqa: E402
from yoda_admin import secrets  # noqa: E402

TLS = os.environ.get("YODA_TLS_DIR", "/etc/yoda/tls")          # CA, readable by clients
TLS_SERVER = "/etc/irods/tls"                                  # key copied here, owned by irods


def need(name):
    v = secrets.read(name)
    if not v:
        sys.exit(f"missing secret {name} (looked in {', '.join(secrets.search_dirs())})")
    return v


def main():
    full = cfgmod.with_defaults(cfgmod.load())
    z = full["zone"]
    host = os.environ.get("YODA_PROVIDER_HOST", z["host"])
    db = {
        "technology": "postgres",
        "host": os.environ.get("YODA_DB_HOST", "db"),
        "name": os.environ.get("YODA_DB_NAME", "ICAT"),
        "odbc_driver": "PostgreSQL",
        "password": need("icat_db_password"),
        "port": int(os.environ.get("YODA_DB_PORT", "5432")),
        "username": os.environ.get("YODA_DB_USER", "irods"),
    }
    env = {
        "irods_client_server_negotiation": "request_server_negotiation",
        # The Yoda ruleset sets acPreConnect to CS_NEG_REQUIRE: every client, the service
        # account included, talks TLS to the provider.
        "irods_client_server_policy": "CS_NEG_REQUIRE",
        "irods_ssl_ca_certificate_file": f"{TLS}/ca.crt",
        "irods_ssl_verify_server": "cert",
        "irods_connection_pool_refresh_time_in_seconds": 300,
        "irods_cwd": f"/{z['name']}/home/rods",
        "irods_default_hash_scheme": "SHA256",
        "irods_default_number_of_transfer_threads": 4,
        "irods_default_resource": z["default_resource"],
        "irods_encryption_algorithm": "AES-256-CBC",
        "irods_encryption_key_size": 32,
        "irods_encryption_num_hash_rounds": 16,
        "irods_encryption_salt_size": 8,
        "irods_home": f"/{z['name']}/home/rods",
        "irods_host": host,
        "irods_match_hash_policy": "compatible",
        "irods_maximum_size_for_single_buffer_in_megabytes": 32,
        "irods_port": z["port"],
        "irods_transfer_buffer_size_for_parallel_transfer_in_megabytes": 4,
        "irods_user_name": "rods",
        "irods_zone_name": z["name"],
        "schema_name": "service_account_environment",
        "schema_version": "v5",
    }
    server = {
        "advanced_settings": {
            "checksum_read_buffer_size_in_bytes": 1048576,
            "default_number_of_transfer_threads": 4,
            "default_temporary_password_lifetime_in_seconds": 120,
            "delay_rule_executors": [],
            "delay_server_sleep_time_in_seconds": 10,
            "dns_cache": {"cache_clearer_sleep_time_in_seconds": 600, "eviction_age_in_seconds": 3600,
                          "shared_memory_size_in_bytes": 5000000},
            "hostname_cache": {"cache_clearer_sleep_time_in_seconds": 600, "eviction_age_in_seconds": 3600,
                               "shared_memory_size_in_bytes": 2500000},
            "maximum_size_for_single_buffer_in_megabytes": 32,
            "maximum_size_of_delay_queue_in_bytes": 0,
            "maximum_temporary_password_lifetime_in_seconds": 1000,
            "migrate_delay_server_sleep_time_in_seconds": 5,
            "number_of_concurrent_delay_rule_executors": 4,
            "stacktrace_file_processor_sleep_time_in_seconds": 10,
            "transfer_buffer_size_for_parallel_transfer_in_megabytes": 4,
            "transfer_chunk_size_for_parallel_transfer_in_megabytes": 40,
        },
        "catalog_provider_hosts": [host],
        "catalog_service_role": "provider",
        "client_server_policy": "CS_NEG_DONT_CARE",
        "connection_pool_refresh_time_in_seconds": 300,
        "client_api_allowlist_policy": "enforce",
        "controlled_user_connection_list": {"control_type": "denylist", "users": []},
        "default_dir_mode": "0750",
        "default_file_mode": "0600",
        "default_hash_scheme": "SHA256",
        "default_resource_name": z["default_resource"],
        "encryption": {"algorithm": "AES-256-CBC", "key_size": 32, "num_hash_rounds": 16, "salt_size": 8},
        "environment_variables": {},
        "federation": [],
        "graceful_shutdown_timeout_in_seconds": 30,
        "host": host,
        "host_access_control": {"access_entries": []},
        "host_resolution": {"host_entries": []},
        "log_level": {k: "info" for k in ("agent", "agent_factory", "api", "authentication", "database",
                                           "delay_server", "genquery2", "legacy", "microservice", "network",
                                           "resource", "rule_engine", "server", "sql")},
        "match_hash_policy": "compatible",
        "negotiation_key": need("irods_negotiation_key")[:32].ljust(32, "x"),
        "plugin_configuration": {
            "authentication": {},
            "database": db,
            "network": {},
            "resource": {},
            "rule_engines": [
                {"instance_name": "irods_rule_engine_plugin-irods_rule_language-instance",
                 "plugin_name": "irods_rule_engine_plugin-irods_rule_language",
                 "plugin_specific_configuration": {
                     "re_data_variable_mapping_set": ["core"],
                     "re_function_name_mapping_set": ["core"],
                     "re_rulebase_set": ["core"],
                     "regexes_for_supported_peps": ["ac[^ ]*", "msi[^ ]*",
                                                    "[^ ]*pep_[^ ]*_(pre|post|except|finally)"]},
                 "shared_memory_instance": "irods_rule_language_rule_engine"},
                {"instance_name": "irods_rule_engine_plugin-cpp_default_policy-instance",
                 "plugin_name": "irods_rule_engine_plugin-cpp_default_policy",
                 "plugin_specific_configuration": {}},
            ],
        },
        "rule_engine_namespaces": [""],
        "schema_name": "server_config",
        "schema_validation_base_uri": "file:///var/lib/irods/configuration_schemas",
        "schema_version": "v5",
        "server_port_range_end": 20199,
        "server_port_range_start": 20000,
        "tls_client": {"ca_certificate_file": f"{TLS}/ca.crt", "ca_certificate_path": "/etc/ssl/certs",
                       "verify_server": "cert"},
        "tls_server": {"certificate_chain_file": f"{TLS_SERVER}/provider.crt",
                       "certificate_key_file": f"{TLS_SERVER}/provider.key",
                       "dh_params_file": f"{TLS_SERVER}/dhparams.pem"},
        "zone_auth_scheme": "native",
        "zone_key": need("irods_zone_key")[:32].ljust(32, "x"),
        "zone_name": z["name"],
        "zone_port": z["port"],
        "zone_user": "rods",
    }
    setup = {
        "admin_password": need("irods_admin_password"),
        "default_resource_directory": "/var/lib/irods/Vault",
        "default_resource_name": z["default_resource"],
        "host_system_information": {"service_account_group_name": "irods",
                                    "service_account_user_name": "irods"},
        "service_account_environment": env,
        "server_config": server,
    }
    out = sys.argv[1] if len(sys.argv) > 1 else "/etc/irods/setup_provider.json"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(setup, fh, indent=2)


if __name__ == "__main__":
    main()
