from importlib import import_module

_LAZY_EXPORTS = {
    "CertificateManager": ".manager",
    "certificate_manager": ".manager",
    "get_certificate_manager": ".manager",
    "InternalCAManager": ".internal_ca",
    "get_internal_ca_manager": ".internal_ca",
    "internal_ca_manager": ".internal_ca",
    "CertificateRotationManager": ".rotation",
    "certificate_rotation_manager": ".rotation",
    "CertificateExpirationMonitor": ".expiration_monitor",
    "RevocationChecker": ".revocation",
    "DynamicSSLManager": ".ssl_manager",
    "get_ssl_manager": ".ssl_manager",
    "init_ssl_manager": ".ssl_manager",
    "ACMEClient": ".acme_client",
    "ACMEChallengeType": ".acme_client",
    "ACMEOrderStatus": ".acme_client",
    "ACMEAccount": ".acme_client",
    "ACMEOrder": ".acme_client",
    "_validate_key_permissions": ".utils",
    "_fix_cert_permissions": ".utils",
    "_fix_cert_dir_permissions": ".utils",
    "_write_file_privileged": ".utils",
    "_read_file_privileged": ".utils",
    "CertificateValidator": ".utils",
    "CertTool": ".admin",
    "cert_tool": ".admin",
    "CertIPBindingManager": ".network",
    "cert_ip_binding_manager": ".network",
}


def __getattr__(name: str):
    module = _LAZY_EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module 'api.certificates' has no attribute '{name}'")
    return getattr(import_module(module, __name__), name)


__all__ = [
    "CertificateManager",
    "certificate_manager",
    "get_certificate_manager",
    "InternalCAManager",
    "get_internal_ca_manager",
    "internal_ca_manager",
    "CertificateRotationManager",
    "certificate_rotation_manager",
    "CertificateExpirationMonitor",
    "RevocationChecker",
    "DynamicSSLManager",
    "get_ssl_manager",
    "init_ssl_manager",
    "ACMEClient",
    "ACMEChallengeType",
    "ACMEOrderStatus",
    "ACMEAccount",
    "ACMEOrder",
    "_validate_key_permissions",
    "_fix_cert_permissions",
    "_fix_cert_dir_permissions",
    "_write_file_privileged",
    "_read_file_privileged",
    "CertificateValidator",
    "CertTool",
    "cert_tool",
    "CertIPBindingManager",
    "cert_ip_binding_manager",
]
