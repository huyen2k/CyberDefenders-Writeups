# Lab-Name-01

## Thông tin chung

- **Nền tảng**: CyberDefenders
- **Mảng kỹ thuật**: SOC Operations
- **Công cụ sử dụng**: Splunk, Wireshark
- **MITRE ATT&CK**: `T1059` (Command and Scripting Interpreter), `T1071` (Application Layer Protocol)

## Kịch bản (Scenario)

> Mô tả ngắn gọn bối cảnh sự cố và mục tiêu điều tra của bài lab.

## Quá trình điều tra

### Câu hỏi 1: ...

- **Phân tích**: Mô tả truy vấn log, bộ lọc hoặc bằng chứng thu thập được.
- **Bằng chứng**:

```text
# Ví dụ Splunk query hoặc lệnh phân tích
index=main | stats count by sourcetype
```

<!-- Thêm ảnh chụp bằng chứng vào thư mục ./images/ và nhúng tại đây:
![Mô tả ảnh](./images/evidence-01.png)
-->

- **Đáp án**: `...`

## Indicators of Compromise (IoCs)

| Loại | Giá trị | Ghi chú |
| :--- | :--- | :--- |
| IP | `x.x.x.x` | C2 Server (ví dụ) |
| Hash (SHA256) | `...` | Payload |
| Domain | `example[.]com` | Malicious domain |

## Kết luận & Bài học kinh nghiệm

- Tóm tắt chuỗi tấn công (Attack Chain).
- Đề xuất phát hiện (Detection Rule) và biện pháp khắc phục.
