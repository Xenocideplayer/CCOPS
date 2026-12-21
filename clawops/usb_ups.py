"""Multi-layer read-only USB & network UPS discovery.

Supports four complementary, strictly read-only detection layers so ClawOps can find a
UPS whether it is already served over NUT/apcupsd or simply plugged into a server's USB port:

1. Local / edge Linux sysfs scan (`/sys/bus/usb/devices`) — zero privileges, zero subprocess.
2. Network NUT `upsd` probe (TCP 3493, `LIST UPS`).
3. Network `apcupsd` NIS probe (TCP 3551, read-only status header).
4. Proxmox VE guest `usb*` passthrough VID matching (works under read-only `PVEAuditor`)
   plus opportunistic `/nodes/{node}/hardware/usb` parsing when permitted.

All untrusted device strings (manufacturer, product, UPS description) are stripped of
control characters and bounded in length via `plain()`.
"""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from clawops.discovery import plain

# Known USB Vendor IDs (lowercase 4-hex) -> (Vendor Name, suggested NUT driver, requires_ups_keyword)
# Vendors that also manufacture non-UPS peripherals (Belkin, Dell, Cypress) require a UPS/battery
# keyword in the product/manufacturer string to prevent false positives on keyboards/docks.
UPS_USB_VENDORS: dict[str, tuple[str, str, bool]] = {
    "051d": ("APC / Schneider Electric", "usbhid-ups", False),
    "0764": ("CyberPower Systems", "usbhid-ups", False),
    "0463": ("Eaton / MGE UPS Systems", "usbhid-ups", False),
    "09ae": ("Tripp Lite", "usbhid-ups", False),
    "0592": ("Powerware / Eaton", "bcmxcp_usb", False),
    "06da": ("Phoenixtec / Vertiv", "nutdrv_qx", False),
    "10af": ("Liebert / Vertiv", "usbhid-ups", False),
    "0f03": ("Unitek / Alpha", "nutdrv_qx", False),
    "0665": ("Voltronic / Cypress UPS", "nutdrv_qx", True),
    "050d": ("Belkin UPS", "usbhid-ups", True),
    "047c": ("Dell UPS", "usbhid-ups", True),
}

_UPS_PRODUCT_KEYWORDS = (
    "ups",
    "uninterruptible",
    "back-ups",
    "smart-ups",
    "power",
    "battery",
    "cyberpower",
    "eaton",
    "tripp",
    "liebert",
    "vertiv",
    "riello",
    "mustek",
    "voltronic",
    "apc",
)

_USB_HOST_VID_PID_RE = re.compile(r"host=([0-9a-fA-F]{4}):([0-9a-fA-F]{4})")
_NUT_UPS_LINE_RE = re.compile(r'^UPS\s+([A-Za-z0-9._-]{1,64})\s+"([^"]*)"')


@dataclass
class UsbUpsDevice:
    """One detected USB or network UPS hardware endpoint."""

    vendor_id: str
    product_id: str
    vendor_name: str
    manufacturer: str
    product: str
    suggested_nut_driver: str
    host: str = ""
    source: str = "sysfs"  # sysfs | proxmox_usb_passthrough | proxmox_hw_usb | nut | apcupsd
    detail: str = ""

    def to_public_dict(self) -> dict[str, str]:
        return {
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "vendor_name": plain(self.vendor_name, 48),
            "manufacturer": plain(self.manufacturer, 60),
            "product": plain(self.product, 60),
            "suggested_nut_driver": plain(self.suggested_nut_driver, 32),
            "host": plain(self.host, 64),
            "source": plain(self.source, 32),
            "detail": plain(self.detail, 80),
        }


def _match_usb_ups(
    vendor_id: str,
    product_id: str,
    manufacturer: str = "",
    product: str = "",
    *,
    host: str = "",
    source: str = "sysfs",
    detail: str = "",
) -> UsbUpsDevice | None:
    vid = vendor_id.strip().lower().removeprefix("0x")
    pid = product_id.strip().lower().removeprefix("0x")
    if len(vid) != 4 or any(c not in "0123456789abcdef" for c in vid):
        return None
    if pid and (len(pid) != 4 or any(c not in "0123456789abcdef" for c in pid)):
        pid = ""
    entry = UPS_USB_VENDORS.get(vid)
    if entry is None:
        return None
    vendor_name, driver, needs_kw = entry
    clean_mfg = plain(manufacturer, 60)
    clean_prod = plain(product, 60)
    if needs_kw:
        blob = f"{clean_mfg} {clean_prod}".lower()
        # For USB passthrough strings where only VID:PID is present, accept Cypress 0665:5161 specifically
        if blob.strip():
            if not any(kw in blob for kw in _UPS_PRODUCT_KEYWORDS):
                return None
        elif not (vid == "0665" and pid == "5161"):
            return None
    return UsbUpsDevice(
        vendor_id=vid,
        product_id=pid,
        vendor_name=vendor_name,
        manufacturer=clean_mfg or vendor_name,
        product=clean_prod or f"USB UPS ({vid}:{pid or 'xxxx'})",
        suggested_nut_driver=driver,
        host=plain(host, 64),
        source=source,
        detail=plain(detail, 80),
    )


def _read_sysfs_str(path: Path) -> str:
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def scan_sysfs_usb_ups(
    sysfs_root: Path = Path("/sys/bus/usb/devices"),
    *,
    host: str = "localhost",
) -> list[UsbUpsDevice]:
    """Scan Linux `/sys/bus/usb/devices` read-only (zero subprocess, unprivileged) for USB UPSes."""
    if not sysfs_root.exists() or not sysfs_root.is_dir():
        return []
    found: list[UsbUpsDevice] = []
    seen: set[tuple[str, str, str]] = set()
    try:
        entries = sorted(sysfs_root.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for dev_dir in entries:
        vid_file = dev_dir / "idVendor"
        if not vid_file.exists():
            continue
        vid = _read_sysfs_str(vid_file)
        if not vid:
            continue
        pid = _read_sysfs_str(dev_dir / "idProduct")
        mfg = _read_sysfs_str(dev_dir / "manufacturer")
        prod = _read_sysfs_str(dev_dir / "product")
        matched = _match_usb_ups(
            vid,
            pid,
            mfg,
            prod,
            host=host,
            source="sysfs",
            detail=f"USB bus {plain(dev_dir.name, 24)}",
        )
        if matched is None:
            continue
        key = (matched.vendor_id, matched.product_id, matched.product)
        if key not in seen:
            seen.add(key)
            found.append(matched)
    return found


def detect_proxmox_usb_ups_passthrough(
    node_name: str,
    config_dict: dict[str, Any],
    *,
    vmid: int | None = None,
    guest_name: str = "",
) -> list[UsbUpsDevice]:
    """Detect USB UPS passthrough lines (`usb0: host=051d:0002,...`) from Proxmox QEMU config."""
    found: list[UsbUpsDevice] = []
    for key, val in config_dict.items():
        if not isinstance(key, str) or not re.fullmatch(r"usb\d{1,2}", key):
            continue
        m = _USB_HOST_VID_PID_RE.search(str(val))
        if not m:
            continue
        vid, pid = m.group(1), m.group(2)
        detail = f"{key} passthrough on {plain(node_name, 32)}"
        if vmid is not None:
            detail += f" -> VM {vmid} ({plain(guest_name, 24)})"
        matched = _match_usb_ups(
            vid,
            pid,
            host=node_name,
            source="proxmox_usb_passthrough",
            detail=detail,
        )
        if matched is not None:
            found.append(matched)
    return found


def parse_proxmox_hardware_usb(
    node_name: str,
    usb_items: list[dict[str, Any]],
) -> list[UsbUpsDevice]:
    """Parse `/api2/json/nodes/{node}/hardware/usb` records when accessible."""
    found: list[UsbUpsDevice] = []
    for item in usb_items:
        if not isinstance(item, dict):
            continue
        matched = _match_usb_ups(
            str(item.get("vendid") or ""),
            str(item.get("prodid") or ""),
            str(item.get("manufacturer") or ""),
            str(item.get("product") or ""),
            host=node_name,
            source="proxmox_hw_usb",
            detail=f"Proxmox host USB on {plain(node_name, 32)}",
        )
        if matched is not None:
            found.append(matched)
    return found


def probe_nut_server(host: str, port: int = 3493, timeout: float = 1.5) -> list[dict[str, str]]:
    """Read-only NUT `upsd` query (`LIST UPS`) returning sanitized UPS names & descriptions."""
    out: list[dict[str, str]] = []
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"LIST UPS\nLOGOUT\n")
            chunks: list[bytes] = []
            total = 0
            while total < 8192:
                data = sock.recv(2048)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                if b"END LIST UPS" in b"".join(chunks):
                    break
            raw = b"".join(chunks).decode("utf-8", "replace")
    except OSError:
        return []
    for line in raw.splitlines():
        m = _NUT_UPS_LINE_RE.match(line.strip())
        if m:
            out.append(
                {
                    "name": plain(m.group(1), 64),
                    "description": plain(m.group(2), 80),
                    "ups_spec": f"{plain(m.group(1), 64)}@{plain(host, 64)}",
                    "source": "nut",
                }
            )
    return out


def probe_apcupsd(host: str, port: int = 3551, timeout: float = 1.5) -> dict[str, str] | None:
    """Read-only `apcupsd` NIS probe (TCP 3551). Returns model/status summary if present."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x00\x06status")
            raw = sock.recv(4096).decode("ascii", "replace")
    except OSError:
        return None
    if "APC" not in raw and "MODEL" not in raw and "STATUS" not in raw:
        return None
    model = ""
    status = ""
    for line in raw.splitlines():
        clean = plain(line, 100)
        if clean.startswith("MODEL"):
            model = plain(clean.split(":", 1)[-1], 60)
        elif clean.startswith("STATUS"):
            status = plain(clean.split(":", 1)[-1], 32)
    return {
        "host": plain(host, 64),
        "model": model or "APC UPS (apcupsd)",
        "status": status or "detected",
        "source": "apcupsd",
    }
