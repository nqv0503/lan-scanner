import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from scapy.all import ARP, Ether, srp

CONG = {22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS",
        445: "SMB", 554: "Camera", 3389: "RDP"}

def lay_mang():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)    # ← thụt lề
    s.connect(("8.8.8.8", 80))
    ip_cua_toi = s.getsockname()[0]
    s.close()
    return ipaddress.ip_network(f"{ip_cua_toi}/24", strict=False)   # ← return

def quet_thiet_bi(mang):
    tl, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(mang)),  # ← dùng mang
                timeout=2, verbose=0)
    return [(r.psrc, r.hwsrc) for _, r in tl]                # ← gom thành list rồi return

def quet_cong(ip):
    mo = []
    for port in CONG:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex((ip, port)) == 0:                # ← dùng ip
                mo.append(port)                              # ← gom thay vì print
    return mo

def main():
    mang = lay_mang()
    print(f"Quét mạng {mang}\n")
    thiet_bi = quet_thiet_bi(mang)
    with ThreadPoolExecutor(max_workers=20) as pool:
        ds_cong = list(pool.map(quet_cong, [ip for ip, mac in thiet_bi]))

    print(f"{'IP':<16}{'MAC':<20}Cổng mở")
    for (ip, mac), cong in zip(thiet_bi, ds_cong):
        print(f"{ip:<16}{mac:<20}{', '.join(f'{p}/{CONG[p]}' for p in cong)}")

main()