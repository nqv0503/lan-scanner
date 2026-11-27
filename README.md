# 🔍 LAN Scanner

Công cụ dòng lệnh viết bằng Python để **phát hiện thiết bị trong mạng LAN**, đoán hãng sản xuất từ địa chỉ MAC và **quét các cổng dịch vụ TCP** đang mở.

*A Python command-line tool that discovers devices on a local network (ARP scan / ping sweep), identifies vendors by MAC OUI, and scans common TCP ports.*

> ⚠️ Chỉ dùng trên mạng của chính bạn hoặc mạng bạn được phép kiểm tra.

## Tính năng
- Tự nhận dải mạng của máy đang chạy (ví dụ `192.168.0.0/24`)
- Phát hiện thiết bị bằng 2 phương pháp:
  - **ARP scan** bằng Scapy: gửi gói ARP broadcast, nhanh và chính xác (cần Npcap và quyền Administrator)
  - **Ping sweep đa luồng + đọc bảng ARP** của hệ điều hành: phương án dự phòng, không cần cài thêm
- Nhận diện hãng sản xuất qua **OUI** (3 byte đầu của MAC). Phát hiện **MAC ngẫu nhiên** mà điện thoại dùng để bảo vệ riêng tư
- Tra tên máy bằng reverse DNS
- Quét 16 cổng phổ biến (SSH, HTTP/HTTPS, SMB, RDP, RTSP...) bằng TCP connect, chạy song song
- Xuất kết quả ra JSON

## Cài đặt
```powershell
git clone https://github.com/nqv0503/lan-scanner.git
cd lan-scanner
pip install -r requirements.txt
```
Muốn dùng ARP scan trên Windows thì cài thêm [Npcap](https://npcap.com) (tích *WinPcap API-compatible mode*), rồi chạy terminal bằng **Run as Administrator**.

Để tra được hãng của mọi thiết bị, tải bảng OUI đầy đủ của IEEE tại [oui.txt](https://standards-oui.ieee.org/oui/oui.txt) và đặt cạnh `scanner.py`.

## Cách dùng
```powershell
python scanner.py                     # quét thiết bị
python scanner.py -p                  # quét thêm cổng
python scanner.py -p -o ketqua.json   # lưu ra JSON
python scanner.py -n 192.168.1.0/24   # chỉ định dải mạng
python scanner.py -m ping             # chỉ dùng ping sweep
```

## Kết quả mẫu
*Dữ liệu minh họa, đã thay địa chỉ thật.*
```
[*] IP của bạn: 192.168.0.103  |  Mạng sẽ quét: 192.168.0.0/24
[*] Phương pháp: ARP (Scapy). Đang tra tên máy và quét cổng...

IP              MAC                 Hãng                        Tên máy
------------------------------------------------------------------------------------------
192.168.0.1     84:16:F9:XX:XX:XX   TP-Link
                └─ Cổng mở: 53/DNS, 80/HTTP
192.168.0.100   3A:XX:XX:XX:XX:XX   MAC ngẫu nhiên (đ.thoại?)
192.168.0.103   (máy của bạn)       -                           LAPTOP-XXXX
                └─ Cổng mở: 135/MS-RPC, 139/NetBIOS, 445/SMB

[+] Tìm thấy 3 thiết bị.
```

## Cách hoạt động
```
          ┌──────────────────────┐
          │ Lấy IP máy + dải /24 │  socket UDP "connect" (không gửi gói) + ipaddress
          └──────────┬───────────┘
                     ▼
     ┌────── Có Npcap + quyền Admin? ──────┐
     │ Có                                  │ Không
     ▼                                     ▼
 ARP broadcast (Scapy)              Ping 254 host song song
 "Who has 192.168.0.x?"             rồi đọc bảng ARP (`arp -a`)
     └──────────────┬──────────────────────┘
                    ▼
     Tra OUI → hãng · Reverse DNS → tên máy
                    ▼
     TCP connect tới các cổng phổ biến (đa luồng)
```

| Khái niệm mạng | Vị trí trong code |
|---|---|
| Subnet /24, địa chỉ mạng và broadcast | `guess_network()` |
| ARP request/reply (lớp 2) | `arp_scan_scapy()` |
| ICMP Echo (ping) | `ping()` |
| ARP cache của hệ điều hành | `read_arp_table()` |
| MAC, OUI, bit locally-administered | `lookup_vendor()` |
| Bắt tay 3 bước TCP | `is_port_open()` |
| Reverse DNS (PTR) | `get_hostname()` |

## Những điều rút ra khi khảo sát mạng thật
- **ARP chỉ hoạt động trong cùng subnet.** Với mạng có 2 router lồng nhau (double NAT), thiết bị ở subnet bên ngoài không xuất hiện trong ARP scan, dù vẫn ping được qua gateway.
- **TTL cho biết số router đã đi qua.** Gói ping trả về với TTL = 63 nghĩa là thiết bị gửi đi với TTL 64 (thường là Linux) và gói đã qua 1 router.
- **Các cổng khác nhau của cùng một router** thường có MAC liên tiếp (ví dụ `...:26` và `...:27`), giúp nhận ra thiết bị đó ở cả 2 subnet.
- **Điện thoại hiện đại dùng MAC ngẫu nhiên** (bit thứ 2 của byte đầu = 1), nên không tra được hãng qua OUI.

## Kiểm chứng bằng Wireshark
- Filter `arp`: thấy các gói *"Who has 192.168.0.x? Tell 192.168.0.103"* do ARP scan sinh ra.
- Filter `tcp.flags.syn==1`: thấy gói SYN gửi tới từng cổng. Cổng mở trả **SYN-ACK**, cổng đóng trả **RST**.

## Hướng phát triển
- [ ] Cảnh báo khi có thiết bị lạ vào mạng (so với danh sách đã biết)
- [ ] Giao diện web bằng Flask
- [ ] SYN scan (half-open) bằng Scapy và so sánh với TCP connect
- [ ] Banner grabbing để nhận diện phiên bản dịch vụ

## Tác giả
**Nguyễn Quốc Việt** — Sinh viên Kỹ thuật Điện tử - Viễn thông, ĐH Khoa học Tự nhiên, ĐHQG-HCM · [GitHub](https://github.com/nqv0503)

## Giấy phép
[MIT](LICENSE)
