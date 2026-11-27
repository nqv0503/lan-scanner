"""
LAN Scanner - Đồ án 1: Công cụ quét mạng LAN bằng Python
=========================================================
Chức năng:
  1. Tìm các thiết bị đang online trong mạng LAN (IP + MAC)
  2. Đoán hãng sản xuất từ địa chỉ MAC
  3. Tra tên máy (hostname)
  4. Quét các cổng (port) phổ biến đang mở

Hai cách tìm thiết bị:
  - Cách A (nhanh, chính xác): gửi gói ARP bằng Scapy  -> cần cài Npcap + chạy quyền Admin
  - Cách B (dự phòng): ping cả dải mạng rồi đọc bảng ARP của Windows (lệnh `arp -a`)

CHỈ dùng trên mạng của chính bạn!
"""

import argparse
import ipaddress
import json
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

# ---------------------------------------------------------------------------
# 1. Bảng tra hãng sản xuất (OUI = 3 byte đầu của MAC). Chỉ là bảng nhỏ minh họa,
#    bạn có thể tự thêm. Bảng đầy đủ: https://standards-oui.ieee.org/oui/oui.txt
# ---------------------------------------------------------------------------
OUI_VENDORS = {
    "00:1A:11": "Google", "3C:5A:B4": "Google", "F4:F5:D8": "Google",
    "00:17:88": "Philips Hue", "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi", "28:CD:C1": "Raspberry Pi",
    "F0:18:98": "Apple", "A4:83:E7": "Apple", "3C:22:FB": "Apple", "BC:D0:74": "Apple",
    "00:E0:4C": "Realtek", "52:54:00": "QEMU/KVM (máy ảo)", "08:00:27": "VirtualBox (máy ảo)",
    "00:0C:29": "VMware (máy ảo)", "00:50:56": "VMware (máy ảo)",
    "50:C7:BF": "TP-Link", "98:DA:C4": "TP-Link", "C0:06:C3": "TP-Link",
    "00:1D:0F": "TP-Link", "14:CC:20": "TP-Link",
    "8C:AA:B5": "Espressif (ESP32/IoT)", "24:0A:C4": "Espressif (ESP32/IoT)",
    "A4:CF:12": "Espressif (ESP32/IoT)",
    "FC:A6:67": "Amazon", "44:65:0D": "Amazon",
    "8C:79:F5": "Samsung", "5C:0A:5B": "Samsung", "A0:CC:2B": "Murata",
    "00:24:D7": "Intel", "3C:A9:F4": "Intel", "F8:94:C2": "Intel",
    "64:09:80": "Xiaomi", "28:6C:07": "Xiaomi", "78:11:DC": "Xiaomi",
}

# Các cổng phổ biến và dịch vụ tương ứng
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 135: "MS-RPC",
    139: "NetBIOS", 443: "HTTPS", 445: "SMB", 554: "RTSP (camera)",
    1900: "UPnP", 3389: "Remote Desktop", 5000: "UPnP/Web", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 9100: "Máy in",
}


def load_ieee_oui(path: str = None) -> None:
    """Nếu có file oui.txt (tải từ IEEE) cạnh scanner.py thì nạp vào bảng tra."""
    import os
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "oui.txt")
    if not os.path.exists(path):
        return
    # Dòng mẫu: "28-6C-07   (hex)		XIAOMI Electronics,CO.,LTD"
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = re.match(r"^([0-9A-F]{2})-([0-9A-F]{2})-([0-9A-F]{2})\s+\(hex\)\s+(.+)$", line.strip())
            if m:
                OUI_VENDORS.setdefault(":".join(m.groups()[:3]), m.group(4).strip())


def lookup_vendor(mac: str) -> str:
    """Đoán hãng sản xuất từ MAC."""
    mac = mac.upper().replace("-", ":")
    # Bit thứ 2 của byte đầu = 1 -> MAC "ngẫu nhiên" (điện thoại hay dùng để bảo vệ riêng tư)
    if int(mac[0:2], 16) & 0b10:
        return "MAC ngẫu nhiên (đ.thoại?)"
    return OUI_VENDORS.get(mac[:8], "Không rõ")


# ---------------------------------------------------------------------------
# 2. Xác định mạng LAN hiện tại
# ---------------------------------------------------------------------------
def get_local_ip() -> str:
    """Lấy IP của máy mình. Mẹo: 'kết nối' UDP tới 1 IP bất kỳ để hệ điều hành
    chọn card mạng ra Internet. UDP không thực sự gửi gói tin nào."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def guess_network(ip: str) -> ipaddress.IPv4Network:
    """Mạng gia đình hầu hết là /24 (255.255.255.0)."""
    return ipaddress.ip_network(f"{ip}/24", strict=False)


# ---------------------------------------------------------------------------
# 3a. Cách A: quét ARP bằng Scapy
# ---------------------------------------------------------------------------
def arp_scan_scapy(network: ipaddress.IPv4Network, timeout: float = 2) -> list[dict]:
    import logging
    logging.getLogger("scapy").setLevel(logging.ERROR)  # ẩn cảnh báo khi chưa cài Npcap
    from scapy.all import ARP, Ether, srp, conf  # import ở đây để Cách B vẫn chạy khi thiếu Npcap
    conf.verb = 0
    # Gói tin: Ethernet broadcast (ff:ff:...) chứa câu hỏi ARP "Ai có IP này?"
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
    answered, _ = srp(packet, timeout=timeout)
    return [{"ip": recv.psrc, "mac": recv.hwsrc.upper()} for _, recv in answered]


# ---------------------------------------------------------------------------
# 3b. Cách B: ping sweep + đọc bảng ARP
# ---------------------------------------------------------------------------
def ping(ip: str) -> None:
    is_win = platform.system() == "Windows"
    cmd = ["ping", "-n", "1", "-w", "500", ip] if is_win else ["ping", "-c", "1", "-W", "1", ip]
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def read_arp_table(network: ipaddress.IPv4Network) -> list[dict]:
    output = subprocess.run(["arp", "-a"], capture_output=True, text=True, errors="ignore").stdout
    devices = []
    # Dòng mẫu Windows: "  192.168.1.1     a4-2b-b0-11-22-33     dynamic"
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", output):
        addr = ipaddress.ip_address(ip)
        mac = mac.upper().replace("-", ":")
        if addr in network and addr != network.broadcast_address and mac != "FF:FF:FF:FF:FF:FF":
            devices.append({"ip": ip, "mac": mac})
    return devices


def ping_sweep_scan(network: ipaddress.IPv4Network) -> list[dict]:
    hosts = [str(h) for h in network.hosts()]
    print(f"[*] Đang ping {len(hosts)} địa chỉ (mất khoảng 10-20 giây)...")
    with ThreadPoolExecutor(max_workers=100) as pool:
        list(pool.map(ping, hosts))
    return read_arp_table(network)


# ---------------------------------------------------------------------------
# 4. Tên máy và quét cổng
# ---------------------------------------------------------------------------
def get_hostname(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return "" if name == ip else name  # Windows đôi khi trả lại chính IP
    except (socket.herror, socket.gaierror, OSError):
        return ""


def is_port_open(ip: str, port: int, timeout: float = 0.5) -> bool:
    """TCP connect: thử 'bắt tay 3 bước' với cổng. Thành công = cổng mở."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0


def scan_ports(ip: str, ports: list[int]) -> list[int]:
    with ThreadPoolExecutor(max_workers=50) as pool:
        results = pool.map(lambda p: (p, is_port_open(ip, p)), ports)
    return [p for p, ok in results if ok]


# ---------------------------------------------------------------------------
# 5. Chương trình chính
# ---------------------------------------------------------------------------
def discover(network, method: str) -> tuple[list[dict], str]:
    if method in ("auto", "arp"):
        try:
            return arp_scan_scapy(network), "ARP (Scapy)"
        except Exception as e:  # thiếu Npcap / không có quyền Admin
            if method == "arp":
                raise
            print(f"[!] Không quét ARP bằng Scapy được ({type(e).__name__}). Chuyển sang ping sweep.")
    return ping_sweep_scan(network), "Ping sweep + bảng ARP"


def main():
    parser = argparse.ArgumentParser(description="Quét thiết bị và cổng trong mạng LAN")
    parser.add_argument("-n", "--network", help="Dải mạng, vd 192.168.1.0/24 (mặc định: tự nhận)")
    parser.add_argument("-m", "--method", choices=["auto", "arp", "ping"], default="auto")
    parser.add_argument("-p", "--ports", action="store_true", help="Quét thêm các cổng phổ biến")
    parser.add_argument("-o", "--output", help="Lưu kết quả ra file JSON")
    args = parser.parse_args()

    load_ieee_oui()
    my_ip = get_local_ip()
    network = ipaddress.ip_network(args.network, strict=False) if args.network else guess_network(my_ip)
    print(f"[*] IP của bạn: {my_ip}  |  Mạng sẽ quét: {network}")

    devices, used = discover(network, args.method)
    # Bảng ARP không chứa chính máy mình -> thêm vào
    if not any(d["ip"] == my_ip for d in devices):
        devices.append({"ip": my_ip, "mac": "(máy của bạn)"})
    devices.sort(key=lambda d: ipaddress.ip_address(d["ip"]))

    print(f"[*] Phương pháp: {used}. Đang tra tên máy" + (" và quét cổng..." if args.ports else "..."))
    with ThreadPoolExecutor(max_workers=30) as pool:
        names = list(pool.map(lambda d: get_hostname(d["ip"]), devices))
    for d, name in zip(devices, names):
        d["hostname"] = name
        d["vendor"] = lookup_vendor(d["mac"]) if ":" in d["mac"] else "-"
        if args.ports:
            d["open_ports"] = scan_ports(d["ip"], list(COMMON_PORTS))

    # In bảng kết quả
    print(f"\n{'IP':<16}{'MAC':<20}{'Hãng':<28}{'Tên máy'}")
    print("-" * 90)
    for d in devices:
        print(f"{d['ip']:<16}{d['mac']:<20}{d['vendor'][:27]:<28}{d['hostname']}")
        if d.get("open_ports"):
            ports = ", ".join(f"{p}/{COMMON_PORTS[p]}" for p in d["open_ports"])
            print(f"{'':<16}└─ Cổng mở: {ports}")
    print(f"\n[+] Tìm thấy {len(devices)} thiết bị.")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(devices, f, ensure_ascii=False, indent=2)
        print(f"[+] Đã lưu kết quả vào {args.output}")


if __name__ == "__main__":
    main()
