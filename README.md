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