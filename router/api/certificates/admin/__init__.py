#!/usr/bin/env python3

from .tools import AdminCertTool

CertTool = AdminCertTool

cert_tool = AdminCertTool()

__all__ = [
    "AdminCertTool",
    "CertTool",
    "cert_tool",
]
