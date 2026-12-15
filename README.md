# headercheck

ใส่ URL ของเว็บ แล้วได้เกรด A-F ตาม security header และ certificate ของเว็บนั้น

โปรเจกต์ฝึก DevSecOps สร้างครบตั้งแต่ Dockerfile, Docker Compose, CI (Gitleaks + Trivy), Kubernetes (k3s), NetworkPolicy ขาเข้าและขาออก, Ingress + TLS ไปจนถึงสคริปต์ smoke test และ backup / restore

## ภาพรวม

```
browser ──https──> Traefik (Ingress, TLS, http→https)
                      │
                      ▼
                web: nginx ×2 ── /api/ ──> api: Python ×2 ──> db: Postgres (PVC)
                (หน้าเว็บ)                      ▲
                                               │ /internal/ (ใช้ token)
                                     worker: Go ┘ ──> เว็บที่ถูกสแกน (อินเทอร์เน็ต)
```

| ส่วน | image | หน้าที่ |
|---|---|---|
| web | `nginx/nginx-unprivileged` + ไฟล์ใน `web/` | ส่งหน้าเว็บ, ใส่ security header, จำกัดอัตราเรียก `/api/` และปิด `/internal/` |
| api | `python:3.14-slim` + Flask + gunicorn | รับ URL, กันไม่ให้สแกน IP ภายใน, เก็บงานและผลลง Postgres |
| worker | Go (multi-stage → distroless) | ดึงงานจาก api, ไปเช็คเว็บนั้น, ส่งผลกลับ |
| db | `postgres:18.7-alpine3.24` | เก็บงานสแกนและผล |

## API

| Method | Path | ทำอะไร |
|---|---|---|
| `POST` | `/api/scans` | body `{"url":"https://..."}` → `{"id":..,"status":"pending"}` |
| `GET` | `/api/scans?limit=10` | ดูรายการสแกนล่าสุด |
| `GET` | `/api/scans/<id>` | ดูผลของงานนั้น (`pending` / `done` / `failed`) |
| `GET` | `/health` | เช็ค db: `200` หรือ `503` (ใช้เป็น readiness) |
| `GET` | `/live` | เช็คแค่ว่า process ยังทำงานอยู่ (ใช้เป็น liveness) |
| `POST` | `/internal/jobs/claim`, `/internal/jobs/<id>/result` | ใช้ระหว่าง worker กับ api เท่านั้น ต้องมี `X-Worker-Token` และ nginx ตอบ `403` ถ้าเรียกจากข้างนอก |

## เกณฑ์ให้คะแนน (เต็ม 100)

| ข้อ | คะแนน | ผ่านเมื่อ |
|---|---|---|
| HTTPS | 15 | เว็บเปิดผ่าน https |
| Trusted certificate | 15 | cert ออกโดย CA ที่เชื่อถือได้ |
| Certificate valid > 14 days | 5 | cert เหลืออายุเกิน 14 วัน |
| Strict-Transport-Security | 15 | มี `max-age` อย่างน้อย 15552000 (180 วัน) |
| Content-Security-Policy | 15 | มี header นี้ |
| X-Content-Type-Options | 10 | เป็น `nosniff` |
| Clickjacking protection | 10 | `X-Frame-Options` เป็น `DENY` / `SAMEORIGIN` หรือ CSP มี `frame-ancestors` |
| Referrer-Policy | 5 | มี header นี้ |
| Permissions-Policy | 5 | มี header นี้ |
| Server version hidden | 5 | header `Server` ไม่มีเลขเวอร์ชัน |

เกรด: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F ต่ำกว่า 40

**เว็บนี้สแกนตัวเองได้ B (85)** ซึ่งเป็นคะแนนสูงสุดเมื่อใช้ cert เซ็นเอง (ไม่ได้ 15 คะแนนของข้อ Trusted certificate)

## ความปลอดภัยที่ทำไว้

**ตัวแอป**
- **กัน SSRF 2 ชั้น:** api เช็คว่า URL ไม่ชี้ไปที่ IP ภายใน (หลังแปลงชื่อเป็น IP แล้ว) และ worker เช็คซ้ำอีกครั้งตอนจะต่อจริง ยกเว้นเฉพาะชื่อที่อยู่ใน `ALLOWED_PRIVATE_HOSTS` (compose = `web`, K8s = `lab01.mshome.net` เพื่อให้สแกนตัวเองได้)
- worker คุยกับ api ผ่าน `/internal/` โดยใช้ token ที่เทียบแบบ constant-time และ nginx ปิด `/internal/` จากข้างนอก
- หน้าเว็บใช้ `textContent` อย่างเดียว (ไม่ใช้ `innerHTML`) ข้อมูลจากเว็บที่ถูกสแกนจึงแทรก HTML ลงหน้าเราไม่ได้

**nginx**
- security header ครบ 6 ตัว (รวม HSTS 1 ปี) ใส่ `always` ให้ออกทุกคำตอบรวมถึง 403/404, และ `server_tokens off`
- จำกัดอัตราเรียก `/api/` ที่ 2 ครั้ง/วินาที (burst 10) เกินแล้วตอบ `429`

**container**
- api, worker, web (ทั้ง compose และ K8s): รันเป็น non-root (10001, 65532, 101), root filesystem อ่านอย่างเดียว, ตัด capabilities ทั้งหมด, ห้ามยกระดับสิทธิ์
- ส่วนที่ต้องเขียนไฟล์ชั่วคราว (gunicorn, nginx) ให้เขียนได้เฉพาะ `/tmp` (tmpfs / `emptyDir`)
- บน K8s ทุกตัวรวมถึง db (uid 70): non-root, ตัด capabilities ทั้งหมด, ห้ามยกระดับสิทธิ์, seccomp `RuntimeDefault`

**Kubernetes**
- namespace บังคับ Pod Security `restricted`
- db ใช้ AppArmor profile ของตัวเอง (`k8s/apparmor/headercheck-db`)
- image อ้างด้วย digest (`@sha256:...`) ไม่ใช้ tag
- Secret (รหัส db, token ของ worker, TLS key) สร้างด้วย `openssl` บนเครื่องที่รัน ไม่มีอยู่ใน Git
- **NetworkPolicy ปิดทั้งขาเข้าและขาออกเป็นค่าเริ่มต้น** แล้วเปิดทีละเส้น:

| pod | ขาเข้า (ใครเข้ามาได้) | ขาออก (ไปหาใครได้) |
|---|---|---|
| web | Traefik → 8080 | api 8000 |
| api | web, worker → 8000 | db 5432 |
| db | api → 5432 | (ไม่มี) |
| worker | (ไม่มี) | api 8000, อินเทอร์เน็ต 80/443 (ยกเว้น IP ภายในทุกช่วง), Traefik 8443 (สแกนตัวเอง) |
| ทุกตัว | | DNS 53 (UDP + TCP) |

## CI (GitHub Actions)

ทำงานทุกครั้งที่ push ขึ้น `main` (ยกเว้นแก้แค่ README):

**Gitleaks** (หาความลับใน Git ทั้งประวัติ) → build 3 image พร้อมกันด้วย matrix (api, worker, web) → **Trivy** (HIGH/CRITICAL = fail) → push ขึ้น GHCR โดยใช้ tag เป็นเลข commit

เครื่องมือใน CI ปักเวอร์ชันแบบตายตัว: `actions/checkout` ด้วย commit SHA ส่วน Gitleaks และ Trivy ด้วย digest

**นโยบาย Trivy:**

| เจอช่องโหว่แบบไหน | ทำอะไร | ตัวอย่างในโปรเจกต์นี้ |
|---|---|---|
| มีเวอร์ชันที่แก้แล้ว | อัปเกรด | web: `apk upgrade` แก้ busybox |
| อยู่ในของที่ไม่ได้ใช้ | ลบออก | api: `pip uninstall -y pip` (pip แถม setuptools รุ่นที่มีช่องโหว่มาด้วย) |
| ยังไม่มีใครแก้ | ประเมินความเสี่ยง แล้วใช้ `--ignore-unfixed` | api: ช่องโหว่ของ Debian base ที่ยังไม่มี fix (ลดความเสี่ยงด้วย non-root, อ่านอย่างเดียว, ตัด capabilities) |

## รันด้วย Docker Compose (ใช้ทดสอบในเครื่อง)

```bash
( umask 077; printf 'PG_PASS=%s\nWORKER_TOKEN=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env )
docker compose up -d --build
curl http://127.0.0.1:8087/health
```

- compose เปิดแค่ web ที่ `127.0.0.1:8087` ส่วน api, worker และ db ไม่ได้เปิด port ออกมา
- แบ่ง network เป็น `frontend` (web, api, worker) และ `backend` (api, db) ซึ่งเป็น `internal: true` คือ web หา db ไม่เจอ และ db ออกอินเทอร์เน็ตไม่ได้
- compose เป็น http อย่างเดียว จึงได้เต็มแค่ 50 คะแนนส่วน header (4 ข้อเรื่อง HTTPS ได้บน K8s)

## รันบน Kubernetes (k3s)

**สิ่งที่ต้องมีก่อน:** k3s ที่เปิด Traefik อยู่ (**ห้าม**ติดตั้งด้วย `--disable traefik`) และ host `lab01.mshome.net` ต้องไม่ถูก Ingress อื่นใช้อยู่ (Traefik เลือกปลายทางจากชื่อ host)

ทำตามลำดับนี้ บนเครื่องที่รัน k3s:

```bash
# 1. โหลด AppArmor profile ของ db ลงเครื่องก่อน
sudo cp k8s/apparmor/headercheck-db /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/headercheck-db

# 2. namespace ก่อน (kubectl apply -f k8s/ จะเรียงไฟล์ตามตัวอักษร)
kubectl apply -f k8s/namespace.yaml

# 3. Secret ของ db และ worker (สร้างแล้วเก็บเลย ไม่แสดงบนจอ)
kubectl create secret generic headercheck -n headercheck \
    --from-literal=PG_PASS="$(openssl rand -hex 32)" \
    --from-literal=WORKER_TOKEN="$(openssl rand -hex 32)"

# 4. TLS: ใช้ cert แบบเซ็นเองชุดเดียวกับโปรเจกต์ shortlink (ชื่อเครื่องเดียวกัน)
kubectl create secret tls web-tls -n headercheck \
    --cert=$HOME/secrets/shortlink-tls/tls.crt --key=$HOME/secrets/shortlink-tls/tls.key

# 5. ที่เหลือทั้งหมด แล้วตรวจด้วย smoke test
kubectl apply -f k8s/
kubectl get pods -n headercheck   # web 2, api 2, worker 1, db 1 ต้องเป็น 1/1 ทุกตัว
bash scripts/smoke.sh
```

แล้วเปิด `https://lab01.mshome.net` เบราว์เซอร์จะเตือนเพราะ cert เซ็นเอง ซึ่งเป็นเรื่องปกติใน lab

### อัปเดตเวอร์ชัน

1. push โค้ด แล้วรอ CI เขียว (CI build ใหม่ทั้ง 3 image ทุกครั้ง แต่ให้เปลี่ยนเฉพาะตัวที่ตั้งใจแก้)
2. หา digest ของ image ที่ tag ตรงกับ commit นั้น (จาก GHCR หรือ log ของ step "Push Image")
3. แก้ `image:` ใน `k8s/<ชื่อ>.yaml` แล้ว push
4. บนเครื่องที่รัน k3s: `git pull && kubectl apply -f k8s/` แล้วรอ `kubectl rollout status deploy/<ชื่อ> -n headercheck`
5. รัน `bash scripts/smoke.sh` ต้องได้ PASS ทุกข้อ

ถ้าแก้แค่ค่าในไฟล์ yaml (env, replicas, NetworkPolicy) ไม่ต้องเปลี่ยน digest ทำแค่ข้อ 4-5

## สคริปต์

### `scripts/smoke.sh`: เช็คหลัง deploy

```bash
bash scripts/smoke.sh
```

| ข้อ | เช็คอะไร | คาดว่า |
|---|---|---|
| 1 | หน้าแรก | `200` |
| 2 | `/api/scans` | `200` |
| 3 | `/internal/` ถูกปิด | `403` |
| 4 | `http://` เด้งไป https | `301` |
| 5 | มี header HSTS | มี |
| 6 | สแกนจริงตั้งแต่ต้นจนจบ (สแกนเว็บตัวเอง) | `done` ภายใน 20 วินาที |

| ตัวแปร | ค่าเริ่มต้น |
|---|---|
| `BASE_URL` | `https://lab01.mshome.net` |
| `HTTP_URL` | `http://lab01.mshome.net` |
| `CACERT` | `$HOME/secrets/shortlink-tls/tls.crt` |
| `SCAN_URL` | เท่ากับ `BASE_URL` |

- ตรวจ cert ด้วย `--cacert` (เชื่อ cert ของเราตัวเดียว) **ไม่ใช้ `-k`** เพราะ `-k` ไม่ตรวจ cert เลย ถ้า Traefik กลับไปใช้ cert ของตัวเอง สคริปต์จะยังผ่าน
- สแกนเว็บตัวเองแทนเว็บข้างนอก เพื่อไม่ให้ FAIL เพราะเว็บคนอื่นล่ม
- ผ่านทุกข้อ = exit 0, มีข้อไหนไม่ผ่าน = exit 1

### `scripts/backup-db.sh`: backup Postgres

```bash
bash scripts/backup-db.sh
```

| ตัวแปร | ค่าเริ่มต้น |
|---|---|
| `NAMESPACE` | `headercheck` |
| `BACKUP_DIR` | `$HOME/backups/headercheck` |
| `KEEP_DAYS` | `7` (ไฟล์เก่ากว่านี้ถูกลบ) |

| ส่วนในสคริปต์ | กันอะไร |
|---|---|
| `set -euo pipefail` | `pg_dump` พังแต่ `gzip` สำเร็จ แล้วได้ไฟล์เปล่าที่ดูเหมือนสำเร็จ |
| `umask 077` | คนอื่นในเครื่องอ่านไฟล์ backup ได้ (ไฟล์ได้สิทธิ์ 600) |
| เขียนลง `.part` ก่อน แล้ว `gzip -t` และ `mv` | หยิบไฟล์ที่เขียนไม่เสร็จหรือเสียไปใช้ |
| `trap cleanup EXIT` | ไฟล์ `.part` ค้างตอนสคริปต์พัง |

### ซ้อมกู้คืน (restore drill)

กู้ลง db ทดสอบ `headercheck_restore` แล้วเทียบจำนวนแถว ไม่แตะ db จริง:

```bash
f=$(ls -t ~/backups/headercheck/headercheck-*.sql.gz | head -1)
kubectl exec deploy/db -n headercheck -- createdb -U headercheck headercheck_restore
gunzip -c "$f" | kubectl exec -i deploy/db -n headercheck -- psql -U headercheck -d headercheck_restore -v ON_ERROR_STOP=1 -q
kubectl exec deploy/db -n headercheck -- psql -U headercheck -d headercheck_restore -tAc "select count(*), max(id) from scans"
```

- ต้องมี `-i` ใน `kubectl exec` ไม่อย่างนั้น psql ไม่ได้รับข้อมูล แต่ยัง exit 0
- ซ้อมเสร็จแล้วลบ db ทดสอบด้วย `dropdb` และ**ตรวจชื่อให้ลงท้ายด้วย `_restore` ทุกครั้ง**
- `kubectl exec` ไปทาง API server → kubelet ไม่ผ่าน network ของ pod NetworkPolicy จึงไม่บล็อก (และแปลว่าสิทธิ์ `pods/exec` ใน RBAC ต้องจำกัดให้ดี)

### ⚠️ ต้องดูแลต่อ

- **cert หมดอายุ 2027-03-07** (ใช้ร่วมกับ shortlink) สร้างไฟล์ใหม่แล้วอัปเดต Secret ทั้ง 2 namespace
- ถ้าเป็นงานจริง: ใช้โดเมนจริงกับ Let's Encrypt ผ่าน cert-manager จะได้ข้อ Trusted certificate และได้เกรด A
- rate limit ของ nginx หลัง Traefik: IP จริงของผู้ใช้หายไปตั้งแต่ทาง LoadBalancer ของ k3s ทุกคนจึงใช้โควตาเดียวกัน ถ้าเป็นงานจริงต้องรักษา IP จริงไว้ (`externalTrafficPolicy: Local` + `real_ip` ใน nginx)
- ทบทวนช่องโหว่ที่ข้ามด้วย `--ignore-unfixed` เป็นระยะ

## ผลทดสอบ (ทดสอบจริง 2026-12-10 ถึง 15)

| เรื่อง | ทดสอบ | ผล |
|---|---|---|
| Compose | network: web → db | `bad address` (คนละ network) ✅ |
| Compose | `docker inspect` | api, web, worker เป็น `ReadonlyRootfs=true` และ `CapDrop=[ALL]` ✅ |
| nginx | สแกนเว็บตัวเอง (http) | 0 → 50/50 คะแนนส่วน header ✅ |
| nginx | เรียก `/api/` รัวๆ 20 ครั้ง | `200` 11 ครั้ง แล้ว `429` ✅ |
| nginx | `/internal/` จากข้างนอก | `403` และ header ยังอยู่ครบ ✅ |
| CI | Trivy ทั้ง 3 image | ผ่านหลังแก้ตามนโยบายข้างบน ✅ |
| K8s | restart pod ของ db | ข้อมูลยังอยู่ (PVC) ✅ |
| K8s | worker เริ่มก่อน api พร้อม | log `claim failed` แล้วกลับมาทำงานเองเมื่อ api พร้อม ✅ |
| NetworkPolicy | web → db | ก่อน: ต่อได้ / หลัง: ต่อไม่ได้ (ชื่อยังแปลงเป็น IP ได้ แต่ถูกบล็อก) ✅ |
| NetworkPolicy | web, db → อินเทอร์เน็ต | ต่อไม่ได้ ✅ |
| NetworkPolicy | worker → อินเทอร์เน็ต (สแกน github.com) | A (95) ✅ |
| Ingress | `http://` | `301` สำหรับ GET (`308` สำหรับ method อื่น) → `https://` ✅ |
| TLS | ดูชื่อบน cert | `CN=lab01.mshome.net` (ก่อนตั้งค่าเป็น `TRAEFIK DEFAULT CERT`) ✅ |
| สแกนตัวเอง | ผ่าน https | C (70) → B (85) หลังเพิ่ม HSTS ✅ |
| Rolling update | เปลี่ยน image ของ web (2 replicas) | pod ใหม่พร้อมก่อน แล้ว pod เก่าค่อยถูกลบ (ดูจาก `rollout status`) ✅ |
| smoke.sh | ปกติ | 6/6 PASS, exit 0 ✅ |
| smoke.sh | ใช้ CA ผิด | ข้อ https ทั้งหมด FAIL พร้อมบอกสาเหตุ (`curl: (60)`), exit 1 ✅ |
| smoke.sh | ปิด worker | ข้อสแกน FAIL `status: pending`, exit 1 ✅ |
| backup | ปกติ / namespace ผิด | ไฟล์สิทธิ์ 600 / exit 1 และไม่มีไฟล์เสียค้าง ✅ |
| restore | กู้ลง db ทดสอบ | 0.15 วินาที ได้ 16 แถว (db จริงมี 17 แถว ต่างกัน 1 แถวที่สร้างหลัง backup = RPO) ✅ |

## ปัญหาที่เคยเจอ

| อาการ | สาเหตุ | แก้ |
|---|---|---|
| api ล้ม: `No usable temporary directory found` | root filesystem อ่านอย่างเดียว แต่ gunicorn ต้องเขียน `/tmp` | tmpfs / `emptyDir` ที่ `/tmp` |
| web ล้ม: `[emerg] mkdir() "/tmp/proxy_temp" failed` | เหตุผลเดียวกันกับ nginx | tmpfs / `emptyDir` ที่ `/tmp` |
| Trivy เจอ setuptools ทั้งที่ไม่ได้ติดตั้ง | pip แถม setuptools มาในตัว (`pip/_vendor/vendor.txt`) | `pip uninstall -y pip` ใน `RUN` เดียวกับตอนติดตั้ง |
| Trivy: `unknown shorthand flag: 'i'` | เขียน `-ignore-unfixed` ขีดเดียว | flag ยาวต้องมี 2 ขีด `--ignore-unfixed` |
| k3s pull image postgres ค้างตลอด | containerd ของ k3s ค้างอยู่ที่ layer เดียว | `sudo systemctl restart k3s` (pod ที่รันอยู่ไม่หยุด) |
| deploy ครั้งแรก rollout timeout | k3s pull image ทีละตัว | รอต่อ หรือเพิ่ม `--timeout` |
| เปลี่ยน host จาก shortlink แล้วหน้าเว็บขึ้น แต่ JS ไม่ทำงาน | เบราว์เซอร์ใช้ `app.js` / `style.css` ของ shortlink จาก cache (URL เดียวกัน) | Ctrl+Shift+R (งานจริง: ใส่ hash ในชื่อไฟล์ หรือตั้ง `Cache-Control`) |
| worker สแกนตัวเองได้ `connection refused` | ขาออกของ worker ยกเว้น IP ภายในไว้ และ IP ของ node:443 คือ LoadBalancer ของ Traefik ซึ่ง kube-proxy เปลี่ยนปลายทางเป็น pod ของ Traefik ก่อน NetworkPolicy ตรวจ | เปิดขาออกไปที่ pod ของ Traefik port 8443 (port ของ pod ไม่ใช่ของ Service) |
| ผิดแต่ไม่มีอะไรเตือน 3 ครั้ง | env `name`/`value` สลับกัน, `podSelector` ขาด `matchLabels:`, `add_header` ไม่มีค่า | ดูสิ่งที่ระบบเก็บจริง (`kubectl describe`, `curl -I`) และทดสอบทุกครั้ง |
