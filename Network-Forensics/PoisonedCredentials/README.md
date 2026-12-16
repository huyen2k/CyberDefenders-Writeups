# PoisonedCredentials

## Thông tin chung

- **Nền tảng**: [CyberDefenders - PoisonedCredentials](https://cyberdefenders.org/blueteam-ctf-challenges/poisonedcredentials/)
- **Độ khó**: Easy
- **Mảng kỹ thuật**: Network Forensics
- **Tệp bằng chứng**: `PoisonedCredentials.pcap` (`269` gói tin, thu thập ngày `21/10/2023`, khoảng `20:27 UTC`)
- **Công cụ sử dụng**: Wireshark
- **MITRE ATT&CK**:
  - `T1557.001` — Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay
  - `T1110.002` — Brute Force: Password Cracking *(nghi vấn crack offline NTLMv2 hash)*
  - `T1021.002` — Remote Services: SMB/Windows Admin Shares
  - `T1078` — Valid Accounts

---

## Kịch bản (Scenario)

> Đội ngũ bảo mật của tổ chức phát hiện các hoạt động mạng bất thường và nghi ngờ có kẻ tấn công đang khai thác các giao thức phân giải tên miền cục bộ (LLMNR / NBT-NS / mDNS) để đầu độc (poisoning) lưu lượng mạng nhằm đánh cắp thông tin xác thực (credentials) và di chuyển ngang (lateral movement) trong mạng nội bộ.
>
> Nhiệm vụ của nhà phân tích là kiểm tra tệp bắt gói tin `PoisonedCredentials.pcap` bằng Wireshark để xác định truy vấn bị gõ sai ban đầu, máy chủ giả mạo của kẻ tấn công, các máy nạn nhân bị ảnh hưởng, tài khoản bị xâm phạm và máy mục tiêu bị truy cập qua SMB.

---

## Kiến thức nền tảng: Cách hoạt động của các giao thức trong cuộc tấn công

Để hiểu rõ từng gói tin trong bài lab, cần nắm cách Windows phân giải tên máy chủ trong mạng LAN và cách xác thực qua SMB/NTLM.

### 1. Cơ chế phân giải tên dự phòng (Name Resolution Fallback) trên Windows

Khi một máy tính Windows cố gắng truy cập một tài nguyên mạng (ví dụ `\\fileshaare` hoặc `\\prinetr`), hệ điều hành sẽ tìm địa chỉ IP tương ứng theo thứ tự ưu tiên sau:

```mermaid
flowchart LR
    A["1. File hosts & DNS Cache"] -->|Không thấy| B["2. DNS Server nội bộ"]
    B -->|NXDOMAIN / Không phân giải được| C["3. LLMNR (UDP/5355)<br/>Multicast 224.0.0.252"]
    C -->|Không có phản hồi| D["4. mDNS (UDP/5353)<br/>Multicast 224.0.0.251"]
    D -->|Không có phản hồi| E["5. NBT-NS (UDP/137)<br/>Broadcast Subnet"]
```

Khi người dùng **gõ sai chính tả** (ví dụ `fileshaare` thay vì `fileshare`), DNS Server trả về không tìm thấy. Lúc này Windows tự động rơi xuống (fallback) các giao thức phân giải tên cục bộ trong cùng phân đoạn mạng (LAN):

- **LLMNR (Link-Local Multicast Name Resolution — `UDP/5355`)**:
  - Gửi truy vấn multicast tới `224.0.0.252` (IPv4) hoặc `ff02::1:3` (IPv6) để hỏi toàn bộ các máy trong cùng link-local: *"Ai có tên là `fileshaare`?"*.
  - Hỗ trợ cả bản ghi `A` (IPv4) và `AAAA` (IPv6).
- **mDNS (Multicast DNS — `UDP/5353`)**:
  - Gửi truy vấn multicast tới `224.0.0.251` (IPv4) cho các tên miền hậu tố `.local` (ví dụ `fileshaare.local`, cờ `"QM"` — yêu cầu phản hồi multicast/unicast).
- **NBT-NS (NetBIOS Name Service — `UDP/137`)**:
  - Giao thức kế thừa từ NetBIOS over TCP/IP, gửi gói tin **Broadcast** tới toàn bộ subnet (trong bài lab này là `192.168.235.255`, địa chỉ MAC đích `ff:ff:ff:ff:ff:ff`).
  - Tên NetBIOS có thêm 1 byte hậu tố (suffix) chỉ định loại dịch vụ, ví dụ `FILESHAARE<20>` trong đó `<20>` (`0x20`) đại diện cho **File Server Service** (dịch vụ chia sẻ tệp SMB).

> [!WARNING]
> **Điểm yếu chí mạng**: Cả LLMNR, mDNS và NBT-NS đều **không có cơ chế xác thực** nguồn phản hồi. Bất kỳ máy nào nằm trong cùng phân đoạn mạng (LAN) đều có thể lắng nghe các gói tin broadcast/multicast này và gửi phản hồi giả mạo (spoofed response) nhanh hơn máy hợp lệ — đây chính là cách hoạt động của công cụ tấn công **Responder**.

### 2. Giao thức SMB2/SMB3 (`TCP/445`) và quy trình xác thực NTLMSSP

Sau khi nhận được phản hồi giả mạo trỏ tên tài nguyên về IP của kẻ tấn công, máy nạn nhân sẽ tự động mở kết nối **SMB (`TCP/445`)** tới IP đó và thực hiện bắt tay xác thực **NTLMSSP** (3 bước Challenge-Response):

1. **`NTLMSSP_NEGOTIATE` (Message Type `0x00000001`)**: Client gửi danh sách các cờ tính năng hỗ trợ (mã hóa, ký gói tin, phiên bản NTLM).
2. **`NTLMSSP_CHALLENGE` (Message Type `0x00000002`)**: Server trả về gói `SMB2 Session Setup Response` với trạng thái `STATUS_MORE_PROCESSING_REQUIRED` (`0xc0000016`), đính kèm:
   - **`NTLM Server Challenge`**: Chuỗi ngẫu nhiên 8 byte.
   - **`Target Info` (AV_PAIR)**: Chứa thông tin định danh của máy chủ như `NetBIOS domain name`, `NetBIOS computer name`, `DNS domain name`, `DNS computer name`, và phiên bản OS (`Version 10.0 Build 19041`).
3. **`NTLMSSP_AUTH` (Message Type `0x00000003`)**: Client dùng **NT Hash** (mật khẩu của user đang đăng nhập) kết hợp với `Server Challenge` để tính toán **NTLMv2 Response** (HMAC-MD5) rồi gửi về server cùng với `Domain`, `User name` và `Workstation`.

**Tại sao kẻ tấn công lại thu được tài khoản?**
- Khi đóng vai server giả mạo, kẻ tấn công chỉ cần tự sinh `Server Challenge`, nhận lại `NTLMSSP_AUTH` từ nạn nhân là đã có đủ cặp **NTLMv2 Hash** (định dạng `user::domain:challenge:NTProofStr:blob`) để mang đi **crack offline** (bằng Hashcat `-m 5600` / John the Ripper) lấy mật khẩu gốc, hoặc chuyển tiếp trực tiếp (**SMB Relay**) sang một máy khác không bật bắt buộc SMB Signing.
- Trong giai đoạn hậu khai thác (Lateral Movement), khi kẻ tấn công đã có mật khẩu hợp lệ, kẻ tấn công đóng vai **Client** kết nối SMB tới máy mục tiêu (`AccountingPC`), hoàn tất xác thực 3 bước trên và thiết lập phiên **Encrypted SMB3** để thực thi lệnh hoặc truy cập dữ liệu.

---

## Quá trình điều tra

### Câu hỏi 1: In the context of the incident described in the scenario, the attacker initiated their actions by taking advantage of benign network traffic from legitimate machines. Can you identify the specific mistyped query made by the machine with the IP address `192.168.232.162`?

- **Phân tích**:
  - Lọc toàn bộ lưu lượng liên quan đến máy `192.168.232.162` trong Wireshark bằng bộ lọc:

```text
ip.addr == 192.168.232.162
```

  - Để lọc hẹp hơn vào các giao thức phân giải tên cục bộ, có thể dùng:

```text
ip.src == 192.168.232.162 && (nbns || llmnr || mdns)
```

- **Bằng chứng**:
  - Tại **Frame 47** (`Time: 74.354273s`, `Oct 21, 2023 20:27:45.448388000 UTC`), máy `192.168.232.162` (MAC: `00:0c:29:fa:cb:e9`) gửi gói tin **NBNS** tới địa chỉ broadcast `192.168.235.255`:
    - `Name query NB FILESHAARE<20>` (hậu tố `<20>` cho thấy người dùng đang cố mở một File Share).
  - Ngay lập tức sau đó, máy này tiếp tục phát các truy vấn **mDNS** tới `224.0.0.251` (**Frame 48, 49, 65, 67, 73, 74, 81, 82**: `fileshaare.local`) và **LLMNR** tới `224.0.0.252` (**Frame 52**: `Standard query 0xaeb2 A fileshaare`).
  - Tên chia sẻ mạng bị gõ sai chính tả là `fileshaare` (dư một ký tự `a` so với `fileshare`).

![Mistyped NBNS, mDNS and LLMNR query from 192.168.232.162](./images/q1-mistyped-query.png)

- **Đáp án**: `fileshaare`

---

### Câu hỏi 2: We are investigating a network security incident. To conduct a thorough investigation, we need to determine the IP address of the rogue machine. What is the IP address of the machine acting as the rogue entity?

- **Phân tích**:
  - Sau khi máy `192.168.232.162` phát truy vấn tìm `fileshaare`, ta kiểm tra xem máy nào trong mạng đã gửi phản hồi tới `192.168.232.162`:

```text
ip.dst == 192.168.232.162
```

  - Hoặc lọc riêng các gói tin phản hồi phân giải tên:

```text
ip.dst == 192.168.232.162 && (nbns || llmnr || mdns)
```

- **Bằng chứng**:
  - Chỉ **~1 mili-giây** sau Frame 47 (`74.354273s`), bắt đầu từ **Frame 50** (`74.355385s`), một máy có địa chỉ IP **`192.168.232.215`** (IPv6 link-local: `fe80::c0a9:714f:8ea7:3313`) liên tiếp gửi phản hồi giả mạo trên cả 3 giao thức:
    - **Frame 50** (`mDNS`): `Standard query response 0x0000 A 192.168.232.215`
    - **Frame 51** (`NBNS`): `Name query response NB 192.168.232.215`
    - **Frame 54** (`mDNS`): `Standard query response 0x0000 AAAA fe80::c0a9:714f:8ea7:3313`
    - **Frame 55** (`LLMNR`): `Standard query response 0xaeb2 A fileshaare A 192.168.232.215`
    - **Frame 56** (`LLMNR`): `Standard query response 0x2ead AAAA fileshaare AAAA fe80::c0a9:714f:8ea7:3313`
    - Tiếp tục lặp lại ở **Frame 66, 71, 72, 75, 78** để đảm bảo nạn nhân nhận được câu trả lời giả mạo.
  - *(Ghi chú thêm từ ảnh)*: Máy `192.168.232.148` (MAC: `00:0c:29:9f:6d:22`) giao tiếp với `192.168.232.162` trên cổng `88` (Kerberos), `389` (LDAP), `135` (RPC) — đây là **Domain Controller** hợp lệ của mạng.

![Rogue machine 192.168.232.215 sending poisoned responses](./images/q2-rogue-machine-ip.png)

- **Đáp án**: `192.168.232.215`

---

### Câu hỏi 3: As part of our investigation, identifying all affected machines is essential. What is the IP address of the second machine that received poisoned responses from the rogue machine?

- **Phân tích**:
  - Để xác định phạm vi ảnh hưởng (scope of compromise), ta lọc toàn bộ lưu lượng liên quan tới máy kẻ tấn công `192.168.232.215`:

```text
ip.addr == 192.168.232.215
```

- **Bằng chứng**:
  - Từ khung chi tiết của **Frame 66**, ta xác định thêm địa chỉ MAC của máy kẻ tấn công `192.168.232.215` là `00:0c:29:44:ca:ef` (VMware).
  - Sau đợt đầu độc máy `192.168.232.162` (từ `74.35s` đến `74.44s`), tới mốc **`249.286604s` (Frame 145)**, kẻ tấn công `192.168.232.215` tiếp tục gửi hàng loạt phản hồi đầu độc tới một địa chỉ IP đích thứ hai là **`192.168.232.176`**:
    - **Frame 145, 152, 157, 161, 167** (`NBNS`): `Name query response NB 192.168.232.215`
    - **Frame 166, 170, 183** (`mDNS`): `Standard query response 0x0000 A 192.168.232.215` / `AAAA fe80::c0a9:714f:8ea7:3313`
    - **Frame 171, 172** (`LLMNR`): `Standard query response 0x4a65 A prinetr A 192.168.232.215` và bản ghi `AAAA`.
  - Chi tiết phát hiện thêm: Máy nạn nhân thứ hai (`192.168.232.176`) bị dính bẫy do gõ sai tên máy in mạng thành **`prinetr`** (thay vì `printer`).

![Second victim machine 192.168.232.176 receiving poisoned responses](./images/q3-second-victim-ip.png)

- **Đáp án**: `192.168.232.176`

---

### Câu hỏi 4: We suspect that user accounts may have been compromised. To assess this, we must determine the username associated with the compromised account. What is the username of the account that the attacker compromised?

- **Phân tích**:
  - Kiểm tra lưu lượng trả về cho máy kẻ tấn công `192.168.232.215` để tìm các phiên xác thực SMB/NTLMSSP:

```text
ip.dst == 192.168.232.215
```

  - Hoặc lọc trực tiếp các gói tin chứa tên người dùng trong NTLMSSP:

```text
ntlmssp.auth.username
```

- **Bằng chứng**:
  - Tại mốc **`398.425090s` (Frame 233)**, kẻ tấn công (`192.168.232.215`, cổng nguồn `34643`) chủ động kết nối tới cổng **`445/TCP` (SMB)** của máy nạn nhân `192.168.232.176` (`SYN, ACK` trả về từ `445 -> 34643`).
  - Tại **Frame 241** (`398.466660s`), gói tin `SMB2 Session Setup Response` (`STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE`) được Wireshark tự động giải mã thông tin phiên (`Session Id: 0x0000400000000001`, đã xác thực thành công tại **Frame 250**):
    - **`Account`**: `janesmith`
    - **`Domain`**: `cybercactus.local`
    - **`Host`**: `WORKSTATION` *(tên workstation do công cụ SMB client của kẻ tấn công khai báo)*
  - Sau khi xác thực thành công ở **Frame 250** (`398.591702s`), hai gói **Frame 252** và **Frame 258** cho thấy phiên đã nâng cấp lên **`Encrypted SMB3`**, chứng tỏ kẻ tấn công đã đăng nhập hợp lệ bằng tài khoản **`janesmith`** vào máy `192.168.232.176`.

![Compromised account janesmith in SMB2 session](./images/q4-compromised-account.png)

- **Đáp án**: `janesmith`

---

### Câu hỏi 5: As part of our investigation, we aim to understand the extent of the attacker's activities. What is the hostname of the machine that the attacker accessed via SMB?

- **Phân tích**:
  - Lọc các gói tin SMB2 gửi từ máy đích về cho kẻ tấn công (`192.168.232.215`):

```text
ip.dst == 192.168.232.215 and smb2
```

  - Kiểm tra trường **`Target Info`** bên trong gói `NTLMSSP_CHALLENGE` (Message Type `0x00000002`) — nơi máy chủ Windows luôn gửi kèm tên NetBIOS, tên DNS và phiên bản hệ điều hành của chính nó trong quá trình bắt tay NTLM.

- **Bằng chứng**:
  - Mở rộng **Frame 241** (`192.168.232.176 -> 192.168.232.215`, `SMB2 Session Setup Response`) -> `NTLM Secure Service Provider` -> `Target Info`:
    - **`Target Name`**: `CYBERCACTUS`
    - **`NTLM Server Challenge`**: `c8eb5e4b7c037617`
    - **`NetBIOS domain name`**: `CYBERCACTUS`
    - **`NetBIOS computer name`**: `ACCOUNTINGPC`
    - **`DNS domain name`**: `cybercactus.local`
    - **`DNS computer name`**: `AccountingPC.cybercactus.local`
    - **`DNS tree name`**: `cybercactus.local`
    - **`Version`**: `Version 10.0 (Build 19041); NTLM Current Revision 15` *(Windows 10 version 2004)*
  - Như vậy, máy mục tiêu (`192.168.232.176`) mà kẻ tấn công truy cập qua SMB có hostname là **`AccountingPC`**.

![Target hostname AccountingPC in NTLMSSP Challenge Target Info](./images/q5-target-hostname.png)

- **Đáp án**: `AccountingPC`

---

## Indicators of Compromise (IoCs) & Bản đồ thực thể mạng

### 1. Các thực thể trong mạng nội bộ (`cybercactus.local`)

| Vai trò | IPv4 | IPv6 Link-Local | MAC Address | Hostname / Ghi chú |
| :--- | :--- | :--- | :--- | :--- |
| **Kẻ tấn công (Rogue Host)** | `192.168.232.215` | `fe80::c0a9:714f:8ea7:3313` | `00:0c:29:44:ca:ef` (VMware) | Khai báo client host `WORKSTATION` khi kết nối SMB |
| **Nạn nhân 1** | `192.168.232.162` | — | `00:0c:29:fa:cb:e9` (VMware) | Gửi truy vấn gõ sai `fileshaare` |
| **Nạn nhân 2 / Mục tiêu SMB** | `192.168.232.176` | — | — | `ACCOUNTINGPC` (`AccountingPC.cybercactus.local`), Windows 10 Build 19041 |
| **Domain Controller (Hợp lệ)** | `192.168.232.148` | — | `00:0c:29:9f:6d:22` (VMware) | Phục vụ Kerberos (88), RPC (135), LDAP (389) |

### 2. Danh sách IoCs

| Loại | Giá trị | Ghi chú |
| :--- | :--- | :--- |
| IP (Attacker) | `192.168.232.215` | Máy giả mạo thực hiện LLMNR/NBT-NS/mDNS Poisoning & SMB Lateral Movement |
| IPv6 (Attacker) | `fe80::c0a9:714f:8ea7:3313` | Địa chỉ IPv6 được quảng bá trong các bản ghi `AAAA` giả mạo |
| MAC (Attacker) | `00:0c:29:44:ca:ef` | MAC của máy ảo kẻ tấn công |
| Mistyped Queries | `fileshaare`, `prinetr` | Hai truy vấn gõ sai bị kẻ tấn công lợi dụng để đầu độc |
| Compromised Account | `CYBERCACTUS\janesmith` | Tài khoản bị chiếm đoạt và sử dụng đăng nhập SMB thành công |
| Target Hostname | `AccountingPC.cybercactus.local` | Máy mục tiêu bị truy cập trái phép qua SMB3 |

---

## Gợi ý mở rộng điều tra (Deep-Dive trong `PoisonedCredentials.pcap`)

Nếu muốn đào sâu hơn ngoài 5 câu hỏi của bài lab để rèn kỹ năng Network Forensics & DFIR, có thể tự kiểm tra thêm các điểm sau ngay trên tệp PCAP:

1. **Truy tìm thời điểm đánh cắp hash ban đầu (Frame 56 -> Frame 233)**:
   - Lọc `ip.addr == 192.168.232.215 && (smb || smb2 || http || ntlmssp)` để xem máy nạn nhân nào (`192.168.232.162` hay `192.168.232.176`) đã gửi gói `NTLMSSP_AUTH` đầu tiên cho kẻ tấn công sau khi bị đầu độc `fileshaare` / `prinetr`.
2. **Trích xuất NTLMv2 Hash và thử bẻ khóa offline**:
   - Từ gói `NTLMSSP_CHALLENGE` (Server Challenge) và `NTLMSSP_AUTH` (NTProofStr + Blob) trong phiên mà nạn nhân kết nối tới kẻ tấn công (hoặc dùng công cụ **PCredz** / **tshark**), ghép chuỗi hash chuẩn NTLMv2 và thử crack bằng **Hashcat (`-m 5600`)** với `rockyou.txt` để tìm mật khẩu dạng rõ của `janesmith`.
3. **Kiểm tra cấu hình SMB Signing trên `AccountingPC`**:
   - Mở **Frame 236** hoặc **Frame 239** (`SMB2 Negotiate Protocol Response` từ `192.168.232.176`), kiểm tra mục `Security mode`: xem `Signing enabled` và `Signing required` đang bật hay tắt. Nếu `Signing required = False`, hệ thống còn có nguy cơ cao bị tấn công **SMB Relay** mà không cần crack mật khẩu.
4. **Phân tích hiện tượng xung đột tên NetBIOS (Frame 146, 153, 158)**:
   - Trong ảnh câu 4 có xuất hiện gói `NBNS Registration response, Name is in conflict NB 192.168.232.148` từ `192.168.232.176` gửi tới `192.168.232.215`. Có thể đọc sâu các gói trước Frame 145 để xem `192.168.232.176` đang truy vấn tên nào trùng với Domain Controller `192.168.232.148` dẫn đến cảnh báo xung đột.
5. **Hoàn thiện bản đồ mạng (Network Mapping)**:
   - Lọc `arp || dhcp || kerberos || dns` để tìm thêm hostname của máy `192.168.232.162`, hostname của Domain Controller `192.168.232.148`, và xác nhận subnet mask (do broadcast là `192.168.235.255`, nhiều khả năng mạng đang dùng `/22` — `192.168.232.0/22`).
6. **Viết & kiểm thử Detection Rule thực tế**:
   - Thử viết một luật **Suricata** hoặc **Zeek** phát hiện một IP đơn lẻ gửi phản hồi LLMNR/NBNS/mDNS cho nhiều tên miền khác nhau (`fileshaare`, `prinetr`), sau đó chạy `suricata -r PoisonedCredentials.pcap` để kiểm chứng cảnh báo nổ ra đúng ở Frame 50 và Frame 145.

---

## Tổng kết: Toàn bộ diễn biến cuộc tấn công (Full Attack Reconstruction)

### 1. Dòng thời gian chi tiết (Timeline)

| Thời gian (Relative) | Frame | Nguồn -> Đích | Giao thức | Diễn biến chính |
| :--- | :---: | :--- | :---: | :--- |
| `63.39s` | 44–45 | `192.168.232.148` -> `192.168.232.162` | TCP (RPC) | Hoạt động bình thường giữa Domain Controller và máy trạm `192.168.232.162`. |
| `74.354s` | 47–49, 52 | `192.168.232.162` -> Broadcast / Multicast | NBNS, mDNS, LLMNR | Người dùng trên `192.168.232.162` gõ sai tên chia sẻ tệp thành `fileshaare` (`FILESHAARE<20>`), kích hoạt truy vấn phân giải tên cục bộ. |
| `74.355s` – `74.445s` | 50–51, 54–56, 66, 71–72, 75, 78–87 | `192.168.232.215` -> `192.168.232.162` | mDNS, NBNS, LLMNR | **Đợt đầu độc #1**: Máy kẻ tấn công `192.168.232.215` phản hồi giả mạo sau ~1ms trên cả 3 giao thức (bản ghi `A` & `AAAA`), mạo danh `fileshaare`. |
| `249.286s` – `252.282s` | 145, 152, 157, 161 | `192.168.232.215` -> `192.168.232.176` | NBNS | **Đợt đầu độc #2 (giai đoạn đầu)**: Kẻ tấn công gửi phản hồi NBNS giả mạo tới máy `192.168.232.176` (`AccountingPC`). Máy nạn nhân phản hồi cảnh báo xung đột tên (`Name is in conflict NB 192.168.232.148` tại Frame 146, 153, 158). |
| `254.178s` – `254.228s` | 166–167, 170–172, 183 | `192.168.232.215` -> `192.168.232.176` | mDNS, NBNS, LLMNR | Máy `192.168.232.176` gõ sai tên máy in thành `prinetr`; kẻ tấn công tiếp tục đầu độc thành công trên cả mDNS, NBNS và LLMNR. |
| `~254s` – `398s` | *(Offline / Credential Harvest)* | `192.168.232.215` | NTLM | Kẻ tấn công thu thập thông tin xác thực NTLMv2 của tài khoản `CYBERCACTUS\janesmith` và tiến hành bẻ khóa (hoặc chuẩn bị thông tin đăng nhập) trong khoảng ~144 giây. |
| `398.425s` – `398.591s` | 233, 236, 239, 241, 250 | `192.168.232.215` <-> `192.168.232.176` | TCP/445, SMB2 (NTLMSSP) | **Di chuyển ngang (Lateral Movement)**: Kẻ tấn công chủ động kết nối SMB tới `AccountingPC` (`192.168.232.176`), vượt qua thử thách NTLM (`Challenge: c8eb5e4b7c037617`) và xác thực thành công bằng tài khoản `janesmith` tại Frame 250 (`Session Id: 0x0000400000000001`). |
| `398.605s` – `398.630s` | 252, 258, 260–261 | `192.168.232.215` <-> `192.168.232.176` | Encrypted SMB3, TCP | Kẻ tấn công trao đổi dữ liệu trên phiên SMB3 đã mã hóa với `AccountingPC` rồi kết thúc phiên (`RST, ACK` tại Frame 261). |

### 2. Sơ đồ chuỗi tấn công (Attack Sequence Diagram)

```mermaid
sequenceDiagram
    autonumber
    participant V1 as Victim 1 (192.168.232.162)
    participant V2 as AccountingPC (192.168.232.176)
    participant A as Attacker (192.168.232.215)

    V1->>A: [74.354s] Broadcast/Multicast NBNS, mDNS, LLMNR: "fileshaare?"
    A-->>V1: [74.355s] Poisoned Response: "fileshaare = 192.168.232.215"

    V2->>A: [249s - 254s] Broadcast/Multicast NBNS, mDNS, LLMNR: "prinetr?"
    A-->>V2: [249s - 254s] Poisoned Response: "prinetr = 192.168.232.215"

    Note over A: Thu thập & bẻ khóa NTLMv2 hash của tài khoản CYBERCACTUS\janesmith

    A->>V2: [398.425s] TCP SYN -> Port 445 (SMB)
    V2-->>A: [398.466s] SMB2 Session Setup Response (NTLMSSP_CHALLENGE, Target: ACCOUNTINGPC)
    A->>V2: SMB2 Session Setup Request (NTLMSSP_AUTH: CYBERCACTUS\janesmith)
    V2-->>A: [398.591s] Frame 250: Authentication Succeeded!
    A<<->>V2: [398.605s - 398.619s] Encrypted SMB3 Traffic -> Close (RST, ACK)
```

### 3. Tường thuật tóm tắt & Biện pháp khắc phục

Cuộc tấn công là một kịch bản **Internal Network Credential Harvesting & Lateral Movement** kinh điển trong môi trường Active Directory (`cybercactus.local`):
- Kẻ tấn công đã đứng sẵn trong cùng phân đoạn mạng nội bộ (tại IP `192.168.232.215`) và chạy công cụ lắng nghe thụ động (như **Responder**) để rình rập các truy vấn phân giải tên bị gõ sai.
- Lợi dụng việc mạng nội bộ vẫn bật **LLMNR, NBT-NS và mDNS**, kẻ tấn công đã đầu độc thành công 2 máy trạm (`192.168.232.162` khi gõ nhầm `fileshaare` và `192.168.232.176` khi gõ nhầm `prinetr`), chiếm đoạt được tài khoản `janesmith`.
- Sau khi có thông tin đăng nhập hợp lệ, kẻ tấn công di chuyển ngang sang máy **`AccountingPC`** (`192.168.232.176`) thông qua **SMB3** để truy cập trái phép tài nguyên hệ thống.

**Khuyến nghị phòng thủ (Hardening & Detection)**:
1. **Tắt LLMNR** qua Group Policy: `Computer Configuration -> Administrative Templates -> Network -> DNS Client -> Turn off multicast name resolution = Enabled`.
2. **Tắt NBT-NS**: Cấu hình DHCP Option `001 Microsoft Disable Netbios Option = 0x2` hoặc tắt NetBIOS over TCP/IP trên từng card mạng.
3. **Tắt mDNS** trên các máy Windows doanh nghiệp nếu không cần thiết (qua Registry `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\EnableMDNS = 0` hoặc chặn `UDP/5353` tại Windows Firewall).
4. **Bật bắt buộc SMB Signing** (`Microsoft network server: Digitally sign communications (always)`) để chặn tấn công SMB Relay.
5. **Ứng phó sự cố ngay lập tức**: Đặt lại mật khẩu cho `CYBERCACTUS\janesmith`, kiểm tra log Windows Event (`Event ID 4624` Logon Type 3, `5140/5145` SMB Share Access) trên máy `AccountingPC` để đánh giá dữ liệu bị truy cập trong phiên Encrypted SMB3, và cô lập thiết bị lạ có MAC `00:0c:29:44:ca:ef` (`192.168.232.215`).
