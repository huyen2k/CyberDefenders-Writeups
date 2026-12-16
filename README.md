# CyberDefenders Writeups

Tổng hợp các báo cáo điều tra (writeups) cho các bài lab trên nền tảng [CyberDefenders](https://cyberdefenders.org/), phục vụ quá trình học tập và rèn luyện kỹ năng Blue Team / SOC Analyst / DFIR.

## Cấu trúc thư mục

```text
CyberDefenders-Writeups/
├── README.md                  # Bảng tổng hợp danh sách lab, mảng kỹ thuật, công cụ & MITRE ATT&CK
├── SOC-Operations/
│   └── Lab-Name-01/
│       ├── README.md          # Báo cáo điều tra chi tiết
│       └── images/            # Ảnh chụp bằng chứng (Splunk query, Wireshark packet...)
├── Network-Forensics/
├── Endpoint-AD-Forensics/
└── Malware-Analysis/
```

## Bảng tổng hợp danh sách Lab

| # | Tên Lab | Mảng kỹ thuật | Công cụ sử dụng | MITRE ATT&CK | Báo cáo |
| :-: | :--- | :--- | :--- | :--- | :---: |
| 01 | Lab-Name-01 | SOC Operations | Splunk, Wireshark | T1059, T1071 | [Writeup](./SOC-Operations/Lab-Name-01/README.md) |
| 02 | PoisonedCredentials | Network Forensics | Wireshark | T1557.001, T1021.002, T1078 | [Writeup](./Network-Forensics/PoisonedCredentials/README.md) |

## Phân loại mảng kỹ thuật

- **SOC-Operations**: Giám sát, phân tích log SIEM (Splunk, ELK, QRadar), triage cảnh báo và điều tra sự cố.
- **Network-Forensics**: Phân tích gói tin mạng (PCAP), Wireshark, Zeek, NetworkMiner.
- **Endpoint-AD-Forensics**: Phân tích artifact hệ thống (Windows Event Logs, Registry, Memory, Disk) và Active Directory.
- **Malware-Analysis**: Phân tích tĩnh/động mã độc, deobfuscation, trích xuất IoCs.
