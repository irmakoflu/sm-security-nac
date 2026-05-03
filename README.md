# S3M NAC Sistemi

Network Access Control (NAC) sistemi — RADIUS protokolü üzerinden AAA (Authentication, Authorization, Accounting) yönetimi.

## Teknolojiler

- **FreeRADIUS 3.2** — RADIUS sunucusu
- **Python 3.13 / FastAPI** — Policy engine
- **PostgreSQL 18** — Kullanıcı ve oturum veritabanı
- **Redis 8** — Oturum önbelleği ve rate limiting
- **Docker Compose** — Servis orkestrasyonu

## Mimari
radtest/radclient
│
▼
FreeRADIUS (1812/1813)
│
▼ rlm_rest
FastAPI Policy Engine (8000)
│
├── PostgreSQL (kullanıcılar, MAC cihazlar, accounting)
└── Redis (aktif oturumlar, rate limit)

## Kurulum

### Gereksinimler

- Docker Desktop
- Docker Compose

### Çalıştırma

1. Repoyu klonla:
```bash
git clone <repo-url>
cd sm_security_final
```

2. `.env` dosyasını oluştur:
```bash
cp .env.example .env
```

3. Sistemi ayağa kaldır:
```bash
docker-compose up -d
```

4. Seed verisini yükle (ilk kurulumda bir kez):
```bash
docker exec nac_api_final python seed.py
```

5. Sistem hazır. Test et:
```bash
docker exec nac_freeradius_final radtest ali_test GizliSifre123! localhost 0 testing123
```

## Servisler

| Servis | Container | Port |
|--------|-----------|------|
| FastAPI | nac_api_final | 8000 |
| FreeRADIUS | nac_freeradius_final | 1812/1813 UDP |
| PostgreSQL | nac_postgres_final | 5432 |
| Redis | nac_redis_final | 6379 |

## API Endpoint'leri

| Endpoint | Metot | Açıklama |
|----------|-------|----------|
| /auth | POST | Kullanıcı kimlik doğrulama |
| /authorize | POST | VLAN ve policy atama (MAB dahil) |
| /accounting | POST | Oturum verisi kaydetme |
| /users | GET | Kullanıcı ve MAC cihaz listesi |
| /sessions/active | GET | Aktif oturumlar (Redis) |

Swagger arayüzü: `http://localhost:8000/docs`

## Test

### Authentication (PAP)
```bash
docker exec nac_freeradius_final radtest ali_test GizliSifre123! localhost 0 testing123
```

### MAB (MAC Authentication Bypass)
```bash
docker exec nac_freeradius_final bash -c "printf 'User-Name = AA:BB:CC:DD:EE:FF\nCalling-Station-Id = AA:BB:CC:DD:EE:FF\nNAS-IP-Address = 10.0.0.1\n' | radclient localhost auth testing123"
```

### Accounting
```bash
# Start
docker exec nac_freeradius_final bash -c "printf 'Acct-Status-Type = Start\nUser-Name = ali_test\nAcct-Session-Id = test-001\nNAS-IP-Address = 10.0.0.1\n' | radclient localhost acct testing123"

# Stop
docker exec nac_freeradius_final bash -c "printf 'Acct-Status-Type = Stop\nUser-Name = ali_test\nAcct-Session-Id = test-001\nNAS-IP-Address = 10.0.0.1\nAcct-Input-Octets = 1024\nAcct-Output-Octets = 2048\n' | radclient localhost acct testing123"
```

### Rate Limiting
```bash
# 5 hatalı denemeden sonra hesap kilitlenir
1..6 | ForEach-Object {
    Invoke-RestMethod -Uri "http://localhost:8000/auth" -Method POST -ContentType "application/json" -Body '{"username": "ali_test", "password": "yanlis"}'
}
```

### Veritabanı Kontrolü
```bash
docker exec nac_postgres_final psql -U nac_admin -d nac_final_db -c "SELECT username, acctsessionid, acctstatustype, acctstarttime, acctstoptime FROM radacct;"
```

## Güvenlik

- Şifreler bcrypt ile hash'lenerek saklanır
- Redis rate limiting ile brute-force koruması (5 deneme / 5 dakika)
- Docker network izolasyonu
- Environment variable'lar `.env` dosyasında, git'e commit edilmez
- FreeRADIUS konfigürasyon dosyaları 640 izinle korunur

## Durdurma

```bash
docker-compose down
```

Veriler PostgreSQL volume'unda korunur, kaybolmaz.