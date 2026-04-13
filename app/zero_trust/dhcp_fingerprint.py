"""
DHCP Fingerprinting — NETCORE Zero-Trust Module
================================================
Passively captures DHCP packets on the network and identifies
the device type (laptop, phone, IoT, server, etc.) from:

  1. DHCP Option 55  — Parameter Request List  (the primary fingerprint)
  2. DHCP Option 60  — Vendor Class Identifier  (e.g. "MSFT 5.0", "android-dhcp-11")
  3. DHCP Option 12  — Hostname                 (e.g. "Shagun-iPhone")
  4. BOOTP chaddr   — MAC address               (OUI → manufacturer)

HOW DHCP FINGERPRINTING WORKS:
  When any device joins a network it sends a DHCP Discover/Request packet
  asking the router for an IP address. Inside that packet, the OS embeds
  a list of DHCP options it would *like* to receive back (Option 55 =
  Parameter Request List).  Every OS/device builds this list differently
  and in a different ORDER — making it a reliable passive fingerprint.

  Example Option 55 sequences:
    Windows 10  → [1,15,3,6,44,46,47,31,33,121,249,43]
    iPhone iOS  → [1,121,3,6,15,119,252,95,44,46]
    Android     → [1,3,6,15,26,28,51,58,59]
    Raspberry Pi→ [1,3,6,12,15,28,40]

  NETCORE captures these packets PASSIVELY (no scanning, no injection)
  and stores the result in Redis so the TrustScorer and DeviceFingerprinter
  can use it instantly.
"""

import json
import threading
import time
import hashlib
from datetime import datetime
from typing import Dict, Optional, List

try:
    from scapy.all import sniff, Ether
    from scapy.layers.dhcp import DHCP, BOOTP
    from scapy.layers.inet import IP, UDP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# ──────────────────────────────────────────────────────────────────────────────
# DHCP Option 55 Fingerprint Database
# Format:  "comma-separated option list" → { os, device_type, vendor, confidence }
# Source:  https://www.fingerbank.org + community databases
# ──────────────────────────────────────────────────────────────────────────────
DHCP_OPT55_DB: Dict[str, Dict] = {

    # ── WINDOWS ───────────────────────────────────────────────────────────────
    "1,15,3,6,44,46,47,31,33,121,249,43":         {"os": "Windows 10/11",     "device_type": "workstation", "vendor": "Microsoft",  "confidence": 95},
    "1,3,6,15,31,33,43,44,46,47,119,121,249,252": {"os": "Windows 10",        "device_type": "workstation", "vendor": "Microsoft",  "confidence": 92},
    "1,15,3,6,44,46,47,31,33,249,43":             {"os": "Windows 7/8",       "device_type": "workstation", "vendor": "Microsoft",  "confidence": 90},
    "1,3,6,15,31,33,44,46,47":                    {"os": "Windows XP",        "device_type": "workstation", "vendor": "Microsoft",  "confidence": 85},
    "1,3,6,15,44,46,47":                          {"os": "Windows Server",    "device_type": "server",      "vendor": "Microsoft",  "confidence": 75},
    "1,3,6,15,31,33,44,46,47,119,121,249,252":    {"os": "Windows 11",        "device_type": "workstation", "vendor": "Microsoft",  "confidence": 93},

    # ── macOS ─────────────────────────────────────────────────────────────────
    "1,121,3,6,15,119,252,95,44,46":              {"os": "macOS 12+",         "device_type": "workstation", "vendor": "Apple",      "confidence": 95},
    "1,121,3,6,15,119,252,95":                    {"os": "macOS 10-11",       "device_type": "workstation", "vendor": "Apple",      "confidence": 90},
    "1,121,3,6,15,119,252":                       {"os": "macOS (older)",     "device_type": "workstation", "vendor": "Apple",      "confidence": 85},
    "1,3,6,15,119,252":                           {"os": "macOS (legacy)",    "device_type": "workstation", "vendor": "Apple",      "confidence": 75},

    # ── iOS / iPadOS ──────────────────────────────────────────────────────────
    "1,121,3,6,15,119,252,95,44,46":              {"os": "iOS 15+",           "device_type": "mobile",      "vendor": "Apple",      "confidence": 94},
    "1,121,3,6,15,119,252,95,44":                 {"os": "iOS 14",            "device_type": "mobile",      "vendor": "Apple",      "confidence": 90},
    "1,121,3,6,15,119,252,95":                    {"os": "iOS 12-13",         "device_type": "mobile",      "vendor": "Apple",      "confidence": 88},
    "1,3,6,15,119,252,95":                        {"os": "iPadOS",            "device_type": "tablet",      "vendor": "Apple",      "confidence": 85},

    # ── Android ───────────────────────────────────────────────────────────────
    "1,3,6,15,26,28,51,58,59":                    {"os": "Android",           "device_type": "mobile",      "vendor": "Google",     "confidence": 92},
    "1,33,3,6,15,26,28,51,58,59":                 {"os": "Android (Samsung)", "device_type": "mobile",      "vendor": "Samsung",    "confidence": 90},
    "1,3,6,12,15,17,26,28,51,54,58,59":           {"os": "Android (older)",   "device_type": "mobile",      "vendor": "Google",     "confidence": 82},
    "1,3,6,15":                                   {"os": "Android (minimal)", "device_type": "mobile",      "vendor": "Google",     "confidence": 60},

    # ── Linux (Desktop/Server) ────────────────────────────────────────────────
    "1,28,2,3,15,6,119,12,44,47,26,121,42":       {"os": "Ubuntu/Debian",     "device_type": "workstation", "vendor": "Canonical",  "confidence": 93},
    "1,2,3,6,12,15,26,28,40,41,42":               {"os": "CentOS/RHEL",       "device_type": "server",      "vendor": "RedHat",     "confidence": 90},
    "1,3,6,12,15,28,40":                          {"os": "Linux (generic)",   "device_type": "workstation", "vendor": "Linux",      "confidence": 70},
    "1,3,6,12,15,28,42":                          {"os": "Linux (systemd)",   "device_type": "workstation", "vendor": "Linux",      "confidence": 75},
    "1,2,3,6,12,15,26,28,42":                     {"os": "Arch/Fedora",       "device_type": "workstation", "vendor": "Linux",      "confidence": 78},

    # ── IoT / Embedded Linux ──────────────────────────────────────────────────
    "1,3,6,12,15,28":                             {"os": "Embedded Linux",    "device_type": "iot",         "vendor": "Unknown",    "confidence": 70},
    "1,3,6,12,15":                                {"os": "BusyBox/udhcpc",    "device_type": "iot",         "vendor": "Embedded",   "confidence": 65},
    "1,3,6":                                      {"os": "IoT (minimal)",     "device_type": "iot",         "vendor": "Unknown",    "confidence": 55},
    "1,3":                                        {"os": "Bare MCU device",   "device_type": "iot",         "vendor": "Unknown",    "confidence": 50},
    "3,1,6":                                      {"os": "IoT Sensor",        "device_type": "iot",         "vendor": "Unknown",    "confidence": 50},

    # ── Network Equipment ─────────────────────────────────────────────────────
    "1,3,6,12,15,26,28,51,58,59,66,67":           {"os": "Cisco IOS",         "device_type": "network_device", "vendor": "Cisco",   "confidence": 95},
    "1,3,6,12,15,28,66,67":                       {"os": "Network Equipment", "device_type": "network_device", "vendor": "Unknown", "confidence": 70},
    "1,3,6,12,15,44":                             {"os": "Router/AP",         "device_type": "network_device", "vendor": "Unknown", "confidence": 65},

    # ── Printers / NAS ────────────────────────────────────────────────────────
    "1,3,6,12,43,60":                             {"os": "Printer",           "device_type": "printer",     "vendor": "Unknown",    "confidence": 80},
    "1,3,6,12,15,44":                             {"os": "NAS/Printer",       "device_type": "printer",     "vendor": "Unknown",    "confidence": 70},
    "1,3,6,12,15,28,43":                          {"os": "Network Printer",   "device_type": "printer",     "vendor": "Unknown",    "confidence": 75},

    # ── Gaming / Smart TV ─────────────────────────────────────────────────────
    "1,3,6,15,28,51,58,59":                       {"os": "PlayStation/Xbox",  "device_type": "gaming",      "vendor": "Unknown",    "confidence": 72},
    "1,3,6,15,119,252":                           {"os": "Smart TV",          "device_type": "media",       "vendor": "Unknown",    "confidence": 65},
}

# ──────────────────────────────────────────────────────────────────────────────
# DHCP Vendor Class Identifier (Option 60) — secondary signal
# ──────────────────────────────────────────────────────────────────────────────
VENDOR_CLASS_DB: Dict[str, Dict] = {
    "MSFT 5.0":        {"os": "Windows",         "device_type": "workstation"},
    "MSFT":            {"os": "Windows",         "device_type": "workstation"},
    "android-dhcp":    {"os": "Android",         "device_type": "mobile"},
    "dhcpcd":          {"os": "Linux/OpenWRT",   "device_type": "iot"},
    "udhcpc":          {"os": "Embedded Linux",  "device_type": "iot"},
    "iPhone":          {"os": "iOS",             "device_type": "mobile"},
    "iPad":            {"os": "iPadOS",          "device_type": "tablet"},
    "Cisco":           {"os": "Cisco IOS",       "device_type": "network_device"},
    "OpenWRT":         {"os": "OpenWRT Router",  "device_type": "network_device"},
    "Roku":            {"os": "Roku OS",         "device_type": "media"},
    "BRCM":            {"os": "Broadcom Chip",   "device_type": "iot"},
}

# Emoji icon for each device type
DEVICE_ICONS = {
    "workstation":    "💻",
    "server":         "🖥️",
    "mobile":         "📱",
    "tablet":         "📱",
    "iot":            "🔌",
    "network_device": "🌐",
    "printer":        "🖨️",
    "gaming":         "🎮",
    "media":          "📺",
    "unknown":        "❓",
}


class DHCPFingerprinter:
    """
    Passively sniffs DHCP packets (UDP port 67/68) and writes device
    identity records to Redis.  Runs in a background daemon thread so
    it never blocks the main NETCORE pipeline.

    Redis keys written:
      dhcp_fingerprint:{ip}   → JSON with os, device_type, vendor, confidence, …
      dhcp_mac:{mac}          → same JSON (keyed by MAC for pre-IP lookups)
      dhcp_devices            → sorted-set of all seen MACs (scored by timestamp)
    """

    def __init__(self, redis_client):
        self.redis = redis_client
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._seen_macs: set = set()   # de-duplicate within one run

    # ── Public API ────────────────────────────────────────────────────────────

    def start(self):
        """Start background DHCP sniffing thread."""
        if not SCAPY_AVAILABLE:
            print("   ⚠️  DHCP Fingerprinter: Scapy not available — skipping")
            return False

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._sniff_loop,
            name="netcore-dhcp-fingerprint",
            daemon=True
        )
        self._thread.start()
        print("   ✅ DHCP Fingerprinter: listening passively on UDP 67/68")
        return True

    def stop(self):
        """Signal the background thread to stop."""
        self._stop_event.set()

    def get_device_info(self, ip: str) -> Optional[Dict]:
        """
        Retrieve stored DHCP fingerprint for an IP from Redis.
        Returns None if this IP never appeared in a DHCP packet.
        """
        raw = self.redis.client.get(f"dhcp_fingerprint:{ip}")
        if raw:
            try:
                return json.loads(raw)
            except Exception:
                return None
        return None

    def get_all_devices(self) -> List[Dict]:
        """Return all DHCP-seen devices from Redis (sorted by seen_at desc)."""
        macs = self.redis.client.zrevrange("dhcp_devices", 0, 99, withscores=False)
        devices = []
        for mac in macs:
            raw = self.redis.client.get(f"dhcp_mac:{mac}")
            if raw:
                try:
                    devices.append(json.loads(raw))
                except Exception:
                    pass
        return devices

    # ── Core sniff loop ───────────────────────────────────────────────────────

    def _sniff_loop(self):
        """Background thread: continuously sniff DHCP packets."""
        while not self._stop_event.is_set():
            try:
                # BPF filter: only UDP 67/68 (DHCP/BOOTP)
                sniff(
                    filter="udp and (port 67 or port 68)",
                    prn=self._handle_packet,
                    store=False,
                    timeout=30,          # re-start sniff every 30 s so stop() is responsive
                    stop_filter=lambda _: self._stop_event.is_set()
                )
            except Exception as e:
                print(f"   ⚠️  DHCP sniffer error: {e}  — retrying in 10 s")
                time.sleep(10)

    def _handle_packet(self, pkt):
        """Called by Scapy for every DHCP packet captured."""
        try:
            if not (BOOTP in pkt and DHCP in pkt):
                return

            dhcp_options = {k: v for k, v in pkt[DHCP].options if isinstance(k, str)}
            msg_type = dhcp_options.get("message-type")  # 1=Discover, 3=Request, 5=ACK

            # We care about Discover (1) and Request (3) — these carry Option 55
            # On ACK (5) we learn the assigned IP
            if msg_type not in (1, 3, 5):
                return

            mac = pkt[Ether].src if Ether in pkt else "unknown"
            assigned_ip = pkt[BOOTP].yiaddr   # "Your IP" — what the server offers
            client_ip   = pkt[BOOTP].ciaddr   # "Client IP" — what client thinks it has

            if msg_type in (1, 3):  # Discover or Request → extract fingerprint
                self._process_discover_request(pkt, mac, dhcp_options)

            elif msg_type == 5:     # ACK → link the now-confirmed IP to the MAC record
                if assigned_ip and assigned_ip != "0.0.0.0":
                    self._link_ip_to_mac(assigned_ip, mac)

        except Exception as e:
            pass   # Never crash the sniffer thread

    # ── Fingerprint extraction ────────────────────────────────────────────────

    def _process_discover_request(self, pkt, mac: str, dhcp_options: dict):
        """Extract all fingerprint signals from a DHCP Discover/Request."""
        if mac in self._seen_macs:
            return   # Avoid redundant processing within same session
        self._seen_macs.add(mac)

        # ── Signal 1: Option 55 — Parameter Request List ──────────────────
        param_list: List[int] = dhcp_options.get("param_req_list", [])
        opt55_key = ",".join(str(x) for x in param_list)

        # ── Signal 2: Option 60 — Vendor Class Identifier ─────────────────
        vendor_class: str = dhcp_options.get("vendor_class_id", b"").decode(errors="ignore").strip()

        # ── Signal 3: Option 12 — Hostname ────────────────────────────────
        hostname: str = dhcp_options.get("hostname", b"").decode(errors="ignore").strip()

        # ── Signal 4: MAC OUI → manufacturer ──────────────────────────────
        oui = mac.replace("-", ":").upper()[:8]     # e.g. "AC:DE:48"
        oui_vendor = self._lookup_oui(oui)

        # ── Identify device ────────────────────────────────────────────────
        identity = self._classify(opt55_key, vendor_class, hostname, oui_vendor)

        record = {
            "mac":          mac,
            "hostname":     hostname or "unknown",
            "option55":     opt55_key,
            "vendor_class": vendor_class or "unknown",
            "oui_vendor":   oui_vendor,
            **identity,
            "seen_at":      datetime.now().isoformat(),
            "source":       "dhcp_passive",
        }

        self._store_record(mac, record)
        self._print_discovery(record)

    def _classify(self, opt55: str, vendor_class: str, hostname: str, oui_vendor: str) -> Dict:
        """
        Multi-signal device classification.
        Priority: Option55 (exact) → Option55 (partial) → Vendor Class → Hostname clues → OUI
        """
        # 1. Exact Option 55 match
        if opt55 in DHCP_OPT55_DB:
            match = DHCP_OPT55_DB[opt55].copy()
            match["icon"] = DEVICE_ICONS.get(match["device_type"], "❓")
            match["match_method"] = "option55_exact"
            return match

        # 2. Fuzzy Option 55 — find longest matching prefix
        best_key, best_len = None, 0
        my_opts = set(opt55.split(","))
        for db_key, db_val in DHCP_OPT55_DB.items():
            db_opts = set(db_key.split(","))
            overlap = len(my_opts & db_opts)
            if overlap > best_len and overlap >= 3:
                best_key, best_len = db_key, overlap

        if best_key:
            match = DHCP_OPT55_DB[best_key].copy()
            match["confidence"] = max(40, match["confidence"] - 20)
            match["icon"] = DEVICE_ICONS.get(match["device_type"], "❓")
            match["match_method"] = "option55_fuzzy"
            return match

        # 3. Vendor Class (Option 60)
        for prefix, info in VENDOR_CLASS_DB.items():
            if prefix.lower() in vendor_class.lower():
                return {
                    **info,
                    "confidence": 75,
                    "icon": DEVICE_ICONS.get(info["device_type"], "❓"),
                    "match_method": "vendor_class",
                }

        # 4. Hostname clues
        h = hostname.lower()
        if any(x in h for x in ["iphone", "ipad", "ios"]):
            return {"os": "iOS", "device_type": "mobile", "vendor": "Apple", "confidence": 80, "icon": "📱", "match_method": "hostname"}
        if "android" in h:
            return {"os": "Android", "device_type": "mobile", "vendor": "Google", "confidence": 78, "icon": "📱", "match_method": "hostname"}
        if any(x in h for x in ["macbook", "imac", "mac-"]):
            return {"os": "macOS", "device_type": "workstation", "vendor": "Apple", "confidence": 80, "icon": "💻", "match_method": "hostname"}
        if any(x in h for x in ["windows", "desktop", "laptop", "pc-", "-pc"]):
            return {"os": "Windows", "device_type": "workstation", "vendor": "Microsoft", "confidence": 75, "icon": "💻", "match_method": "hostname"}
        if any(x in h for x in ["raspberry", "rpi", "arduino", "esp32", "esp8266"]):
            return {"os": "Embedded Linux", "device_type": "iot", "vendor": "Raspberry Pi", "confidence": 90, "icon": "🔌", "match_method": "hostname"}
        if any(x in h for x in ["router", "switch", "ap-", "cisco", "ubiquiti"]):
            return {"os": "Network OS", "device_type": "network_device", "vendor": oui_vendor, "confidence": 75, "icon": "🌐", "match_method": "hostname"}

        # 5. OUI fallback
        if oui_vendor != "Unknown":
            return {
                "os": f"Unknown ({oui_vendor} device)",
                "device_type": "unknown",
                "vendor": oui_vendor,
                "confidence": 40,
                "icon": "❓",
                "match_method": "oui_only",
            }

        return {
            "os": "Unknown",
            "device_type": "unknown",
            "vendor": "Unknown",
            "confidence": 0,
            "icon": "❓",
            "match_method": "none",
        }

    # ── OUI vendor lookup ─────────────────────────────────────────────────────

    def _lookup_oui(self, oui: str) -> str:
        """
        Minimal OUI→manufacturer lookup (top vendors only).
        In production you would load the full IEEE OUI database.
        """
        OUI_MAP = {
            "AC:DE:48": "Apple",        "F8:1E:DF": "Apple",
            "00:50:56": "VMware",        "00:0C:29": "VMware",
            "08:00:27": "VirtualBox",    "52:54:00": "QEMU/KVM",
            "B8:27:EB": "Raspberry Pi",  "DC:A6:32": "Raspberry Pi",
            "E4:5F:01": "Raspberry Pi",  "28:CD:C1": "Raspberry Pi",
            "00:50:F2": "Microsoft",     "28:18:78": "Microsoft",
            "00:17:88": "Philips Hue",   "CC:2D:E0": "Samsung",
            "B0:BE:76": "Samsung",       "00:1A:11": "Google",
            "94:EB:2C": "Google",        "F4:F5:D8": "Google",
            "7C:D1:C3": "Amazon Echo",   "FC:65:DE": "Amazon Echo",
            "AC:63:BE": "Sony",          "70:26:05": "Cisco",
            "00:1B:17": "Cisco",         "00:E0:4C": "Realtek",
            "00:23:54": "D-Link",        "C8:3A:35": "Tenda",
        }
        for prefix, vendor in OUI_MAP.items():
            if oui.startswith(prefix):
                return vendor
        return "Unknown"

    # ── Redis storage ─────────────────────────────────────────────────────────

    def _store_record(self, mac: str, record: Dict):
        """Store device record in Redis under MAC key."""
        ttl = 86400 * 7   # keep for 7 days
        self.redis.client.setex(f"dhcp_mac:{mac}", ttl, json.dumps(record))
        # Add to sorted set (score = unix timestamp for ordering)
        self.redis.client.zadd("dhcp_devices", {mac: time.time()})
        self.redis.client.expire("dhcp_devices", ttl)

    def _link_ip_to_mac(self, ip: str, mac: str):
        """
        Called on DHCP ACK: the server has confirmed which IP goes to which MAC.
        Copy the MAC record to the IP key so TrustScorer can look it up by IP.
        """
        raw = self.redis.client.get(f"dhcp_mac:{mac}")
        if raw:
            self.redis.client.setex(f"dhcp_fingerprint:{ip}", 86400 * 7, raw)
            data = json.loads(raw)
            print(f"   🔗 DHCP ACK: {ip}  ←→  {mac}  ({data.get('icon','')} {data.get('os','?')})")

    # ── Logging ───────────────────────────────────────────────────────────────

    def _print_discovery(self, record: Dict):
        icon    = record.get("icon", "❓")
        os_     = record.get("os", "?")
        dtype   = record.get("device_type", "?")
        conf    = record.get("confidence", 0)
        mac     = record.get("mac", "?")
        host    = record.get("hostname", "?")
        method  = record.get("match_method", "?")
        print(
            f"   {icon}  DHCP Device Discovered  |  MAC: {mac}  |  Host: {host}\n"
            f"       OS: {os_}  |  Type: {dtype}  |  Confidence: {conf}%  |  Method: {method}"
        )
