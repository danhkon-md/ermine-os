"""Oriel NKCP v1 decoder and Oriel Live fail-closed MCP bridge for Ermine / NEST."""

from .confinement import MAX_CAPTURE_BYTES, MAX_NEST_BYTES, MAX_POLICY_BYTES
from .policy import ORIEL_POLICY_FILE_ENV, CapsuleGrant, OrielPolicy, PolicyError, load_policy
from .protocol import (
    BOOT_INFO_SIZE,
    FORENSIC_REPORT_SIZE,
    HEADER_SIZE,
    MSG_BOOT_INFO,
    MSG_FORENSIC_REPORT,
    NKCP_MAGIC,
    NKCP_VERSION,
    NkcpProtocolError,
    encode_boot_info,
    encode_forensic_report,
    parse_stream,
)

__all__ = [
    "BOOT_INFO_SIZE",
    "FORENSIC_REPORT_SIZE",
    "HEADER_SIZE",
    "MAX_CAPTURE_BYTES",
    "MAX_NEST_BYTES",
    "MAX_POLICY_BYTES",
    "MSG_BOOT_INFO",
    "MSG_FORENSIC_REPORT",
    "NKCP_MAGIC",
    "NKCP_VERSION",
    "ORIEL_POLICY_FILE_ENV",
    "CapsuleGrant",
    "NkcpProtocolError",
    "OrielPolicy",
    "PolicyError",
    "encode_boot_info",
    "encode_forensic_report",
    "load_policy",
    "parse_stream",
]
