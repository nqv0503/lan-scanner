# 🔍 LAN Scanner

Công cụ Python **phát hiện các thiết bị trong mạng LAN** bằng ARP scan và **quét các cổng dịch vụ TCP** đang mở trên từng thiết bị.

*A Python tool that discovers devices on the local network with an ARP scan (Scapy) and checks common TCP ports on each device using a thread pool.*

> ⚠️ Chỉ dùng trên mạng của chính bạn hoặc mạng bạn được phép kiểm tra.

## Tính năng
- Tự nhận dải mạng /24 của máy đang chạy
- **ARP scan** bằng Scapy: gửi một gói ARP broadcast tới cả dải, nhận về **IP và MAC** của mọi thiết bị trong khoảng 2 giây
- Phát hiện được cả thiết bị **chặn ping** (ví dụ điện thoại), vì thiết bị nào dùng mạng cũng phải trả lời ARP
- **Quét 7 cổng phổ biến** (SSH, DNS, HTTP, HTTPS, SMB, RTSP camera, RDP) bằng TCP connect
- Quét cổng **song song** cho nhiều thiết bị cùng lúc bằng `ThreadPoolExecutor`

## Yêu cầu
- Python 3.10 trở lên
- [Npcap](https://npcap.com) trên Windows (khi cài, tích *WinPcap API-compatible mode*)
- Chạy terminal bằng **quyền Administrator**, vì Scapy cần gửi gói tin thô

## Cài đặt và chạy
```powershell
git clone https://github.com/nqv0503/lan-scanner.git
cd lan-scanner
pip install -r requirements.txt
python scanner.py
```

## Kết quả chạy thật
*MAC đã được che bớt.*
```
Quét mạng 192.168.0.0/24

IP              MAC                 Cổng mở
192.168.0.1     84:16:f9:XX:XX:XX   22/SSH, 80/HTTP
192.168.0.102   6c:2f:80:XX:XX:XX   80/HTTP, 445/SMB
```

## Cách hoạt động
```
lay_mang()        Mở socket UDP "connect" tới 8.8.8.8 (không gửi gói nào) để biết IP của máy
                  → tính ra dải mạng /24
        │
        ▼
quet_thiet_bi()   Ether(dst=ff:ff:ff:ff:ff:ff) / ARP(pdst=dải mạng)
                  "Who has 192.168.0.x?" → nhận các ARP reply → danh sách (IP, MAC)
        │
        ▼
quet_cong()       Với mỗi thiết bị: thử bắt tay TCP tới 7 cổng (timeout 0.5s)
                  chạy song song 20 thiết bị một lúc
        │
        ▼
main()            In bảng IP | MAC | Cổng mở
```

| Khái niệm mạng | Hàm |
|---|---|
| Subnet /24, địa chỉ mạng | `lay_mang()` |
| ARP request/reply, broadcast lớp 2 | `quet_thiet_bi()` |
| Bắt tay 3 bước TCP (SYN → SYN-ACK → ACK) | `quet_cong()` |
| Đa luồng | `ThreadPoolExecutor` trong `main()` |

## Quá trình phát triển
Dự án được viết qua từng bước nhỏ, mỗi bước giải quyết một hạn chế của bước trước:

| Bước | Cách làm | Kết quả đo được |
|---|---|---|
| 1 | `ping` lần lượt 254 địa chỉ | Khoảng **1–2 phút** |
| 2 | `ping` song song 100 luồng | **1,3 giây**, nhưng bỏ sót máy chặn ping |
| 3 | Đọc bảng `arp -a` của Windows | Lấy được MAC, nhưng chỉ thấy máy đã từng liên lạc |
| 4 | **ARP scan bằng Scapy** | Khoảng 2 giây, thấy cả điện thoại chặn ping |
| 5 | Thêm quét cổng TCP | Biết thiết bị đang chạy dịch vụ gì |

## Những điều rút ra khi khảo sát mạng thật
- **Ping không đáng tin để tìm thiết bị.** Trên cùng một mạng, ping chỉ thấy 2 thiết bị, còn ARP scan thấy 4. Hai thiết bị bị sót là điện thoại có tường lửa bỏ qua ICMP.
- **MAC ngẫu nhiên:** điện thoại hiện đại đổi MAC để bảo vệ riêng tư. Nhận biết bằng ký tự thứ 2 của MAC là `2`, `6`, `A` hoặc `E`.
- **ARP chỉ hoạt động trong cùng subnet.** Mạng nhà có 2 router lồng nhau (double NAT) thì phải quét từng mạng riêng.
- **Kết quả quét cổng có thể dao động** giữa các lần chạy: router gia đình trả lời chậm khi nhận nhiều kết nối cùng lúc, quá thời gian chờ là bị tính như cổng đóng.

## Kiểm chứng bằng Wireshark
- Filter `arp`: thấy các gói *"Who has 192.168.0.x? Tell ..."* do `quet_thiet_bi()` gửi ra.
- Filter `tcp.flags.syn==1`: thấy các gói SYN do `quet_cong()` gửi tới từng cổng. Cổng mở trả **SYN-ACK**, cổng đóng trả **RST**.

## Hướng phát triển
- [ ] Tra hãng sản xuất từ MAC (bảng OUI của IEEE)
- [ ] Cho chọn dải mạng và danh sách cổng bằng tham số dòng lệnh (`argparse`)
- [ ] Xuất kết quả ra file JSON/CSV
- [ ] Cảnh báo khi có thiết bị lạ vào mạng
- [ ] Tăng thời gian chờ và quét lại để giảm sai lệch

## Tác giả
**Nguyễn Quốc Việt** — Sinh viên Kỹ thuật Điện tử - Viễn thông, ĐH Khoa học Tự nhiên, ĐHQG-HCM · [GitHub](https://github.com/nqv0503)

## Giấy phép
[MIT](LICENSE)
