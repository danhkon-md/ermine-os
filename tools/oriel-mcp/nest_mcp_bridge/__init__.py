"""Oriel NKCP v1 decoder and MCP bridge for Ermine / NEST."""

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
    "MSG_BOOT_INFO",
    "MSG_FORENSIC_REPORT",
    "NKCP_MAGIC",
    "NKCP_VERSION",
    "NkcpProtocolError",
    "encode_boot_info",
    "encode_forensic_report",
    "parse_stream",
]
