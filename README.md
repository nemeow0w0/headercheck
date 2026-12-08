# headercheck

ใส่ URL ของเว็บ แล้วได้เกรด A-F ตาม security header และ certificate ของเว็บนั้น

```
browser → web (nginx) ──/api/──> api (Python) ──> db (Postgres)
                                   ▲
                       worker (Go) ┘  ← ดึงงานจาก api แล้วไปเช็คเว็บข้างนอก
```

| ส่วน | ภาษา | หน้าที่ |
|---|---|---|
| `web/` | HTML/JS | หน้าเว็บ (nginx ส่งไฟล์ + ส่งต่อ `/api/` ไปให้ api) |
| `api/` | Python (Flask) | รับ URL, เช็คว่าไม่ใช่ IP ภายใน, เก็บงานและผลลง Postgres |
| `worker/` | Go | ดึงงานจาก api ผ่าน `/internal/`, เช็คเว็บ, ส่งผลกลับ |

## เกณฑ์ให้คะแนน (เต็ม 100)

| เช็ค | คะแนน |
|---|---|
| HTTPS | 15 |
| Certificate น่าเชื่อถือ | 15 |
| Certificate เหลืออายุมากกว่า 14 วัน | 5 |
| Strict-Transport-Security (max-age ≥ 180 วัน) | 15 |
| Content-Security-Policy | 15 |
| X-Content-Type-Options: nosniff | 10 |
| X-Frame-Options หรือ CSP frame-ancestors | 10 |
| Referrer-Policy | 5 |
| Permissions-Policy | 5 |
| ไม่บอกเวอร์ชันใน Server header | 5 |

A ≥ 90 / B ≥ 75 / C ≥ 60 / D ≥ 40 / F ต่ำกว่านั้น

## ความคืบหน้า

| ช่วง | งาน | วันที่ | เวลา | คำใบ้ |
|---|---|---|---|---|
| H1 | Dockerfile × 3 (api, worker, web) | | | |
| H2 | compose: 4 service + healthcheck + แยก network | | | |
| H3 | nginx: ปิด `/internal/` + security header + rate limit | | | |
| H4 | CI: build 3 image + Trivy + push | | | |
| H5 | K8s: Deployment, Postgres, NetworkPolicy, Ingress | | | |
| H6 | bash: smoke test + backup | | | |
