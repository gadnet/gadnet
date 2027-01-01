#!/usr/bin/env python3

from .ip_binding import (
    CertificateIPBinding,
    CertificateIPBindingManager,
    cert_ip_binding_manager,
)

CertIPBindingManager = CertificateIPBindingManager

__all__ = [
    "CertIPBindingManager",
    "CertificateIPBinding",
    "CertificateIPBindingManager",
    "cert_ip_binding_manager",
]
