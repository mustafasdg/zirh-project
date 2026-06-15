# TrustMail — Güvenli Mesajlaşma ve Dosya Paylaşımı

**Bilgi Güvenliği ve Kriptografi Dersi — Dönem Sonu Projesi**

| | |
|---|---|
| **Takım Adı** | Apex |
| **Proje Adı** | TrustMail – Güvenli Mesajlaşma ve Dosya Paylaşımı (Web) |
| **Teslim Tarihi** | 18 Mayıs 2026 |
| **Danışman** | Ahmet Ali Süzen |
| **Takım Üyeleri** | Kemal Sebzeci (2312729009), Nasser Abdullah Hasan NASSER (2012721311) |

---

## 1. Proje Özeti

TrustMail, güvenilmeyen ortamda veri gizliliği, bütünlüğü ve kimlik doğrulamasını sağlayan bir güvenli mesajlaşma ve dosya paylaşım uygulamasıdır.

Kullanıcıdan gelen veriler **Regex** ile doğrulanır; mesaj ve dosyalar **AES-256-GCM** ile şifrelenir; AES anahtarı **RSA-OAEP** ile güvenli şekilde iletilir; mesajlar **RSA-PSS** dijital imza ile doğrulanır; parola ve veri bütünlüğü **PBKDF2/Scrypt** ve **SHA-256/512** ile korunur.

## 2. Kullanılan Kriptografik Bileşenler

| Bileşen | Yöntem | Açıklama |
|---|---|---|
| Regex Doğrulama | Regex | IBAN, e-posta, T.C. Kimlik No, telefon, kredi kartı format kontrolü |
| Simetrik Şifreleme | AES-256-GCM | Mesaj ve dosya içeriklerinin şifrelenmesi |
| Asimetrik Şifreleme | RSA-2048 OAEP | AES anahtarının güvenli taşınması |
| Dijital İmza | RSA-PSS + SHA-256 | Mesaj özgünlüğü ve kimlik doğrulama |
| Bütünlük Kontrolü | SHA-256 / SHA-512 | Metin ve dosya hash'i |
| Parola Güvenliği | PBKDF2 / Scrypt + Salt | Parola hashleme ve doğrulama |

## 3. Sistem Akışı

1. Kullanıcının girdiği veriler **Regex** ile doğrulanır.
2. Mesaj ve/veya dosya **AES-256-GCM** ile şifrelenir.
3. AES anahtarı **RSA-OAEP** ile şifrelenerek güvenli kanal üzerinden gönderilir.
4. Gönderen **RSA-PSS** dijital imza üretir, alıcı doğrular.
5. Parolalar **PBKDF2/Scrypt + Salt** ile güvenli şekilde hashlenir.
6. Veri bütünlüğü **SHA-256** hash karşılaştırması ile kontrol edilir.

## 4. Güvenlik Hedefleri

| Hedef | Yöntem |
|---|---|
| **Gizlilik** | AES-256-GCM + RSA-OAEP anahtar taşıma |
| **Bütünlük** | SHA-256 hash + dijital imza doğrulama |
| **Kimlik Doğrulama** | RSA-PSS imzalama ve doğrulama |
| **Parola Güvenliği** | Salt + PBKDF2 / Scrypt |

## 5. Kullanılan Teknolojiler

- **Python & FastAPI**: Yüksek performanslı asenkron arka uç (backend).
- **Jinja2 & Vanilla CSS/JS**: Dinamik, duyarlı ve modern ön yüz (frontend).
- **cryptography**: Güvenlik standartlarına uygun kriptografi kütüphanesi (AES, RSA, PBKDF2, Scrypt).
- **pytest**: Birim ve entegrasyon testleri (23 test).

## 6. Proje Yapısı

```
trustmail/
├── app/
│   ├── main.py           # FastAPI uygulaması, API endpoint'leri, hata yönetimi
│   ├── validators.py     # Regex doğrulama kuralları (e-posta, IBAN, TCKN vb.)
│   ├── crypto.py         # AES-256-GCM şifreleme/çözme işlemleri
│   ├── hash_security.py  # PBKDF2/Scrypt parola hashleme, SHA-256/512 bütünlük
│   └── asymmetric.py     # RSA anahtar üretimi, OAEP ve PSS imza fonksiyonları
├── templates/
│   └── index.html        # Tek sayfalık uygulama (SPA) arayüz şablonu
├── static/
│   ├── style.css         # Koyu tema, glassmorphism, responsive tasarım
│   └── app.js            # İstemci tarafı mantık, API çağrıları, görüntüleme
├── tests/
│   ├── test_crypto.py         # AES-256-GCM birim testleri
│   ├── test_asymmetric.py     # RSA anahtar/imza testleri
│   ├── test_hash_security.py  # Hash ve parola testleri
│   ├── test_api_week3.py      # API endpoint testleri
│   └── test_final.py         # Uçtan uca entegrasyon testleri
├── requirements.txt
└── README.md
```

## 7. Kurulum ve Çalıştırma

**Gereksinimler:** Python 3.10+

```bash
# 1. Sanal ortam oluşturun ve aktifleştirin
python3 -m venv .venv
source .venv/bin/activate

# 2. Gerekli kütüphaneleri kurun
pip install -r requirements.txt

# 3. Uygulamayı başlatın
uvicorn app.main:app --reload
```

Uygulama açıldıktan sonra tarayıcıda `http://127.0.0.1:8000` adresine giderek **TrustMail Vault** arayüzüne erişebilirsiniz.

## 8. API Endpoint Listesi

Tüm JSON yanıtları standart format: `{ "ok": true/false, "data": {...}, "message": "..." }`

| Endpoint | Yöntem | Açıklama |
|---|---|---|
| `GET /` | HTML | Ana arayüz (SPA) |
| `GET /api/health` | JSON | Sağlık kontrolü |
| `POST /validate` | HTML | Regex ile bilgi doğrulama |
| `POST /encrypt-message` | HTML | AES-256-GCM mesaj şifreleme |
| `POST /decrypt-message` | HTML | AES-256-GCM mesaj çözme |
| `POST /keys/generate` | JSON | RSA-2048 anahtar çifti üretimi |
| `POST /keys/encrypt-aes` | JSON | AES anahtarını RSA ile şifreleme |
| `POST /keys/decrypt-aes` | JSON | Şifreli AES anahtarını RSA ile çözme |
| `POST /sign` | JSON | RSA-PSS mesaj imzalama |
| `POST /verify` | JSON | RSA-PSS imza doğrulama |
| `POST /hash/password` | JSON | PBKDF2/Scrypt parola hashleme |
| `POST /hash/verify` | JSON | Parola doğrulama |
| `POST /hash/text` | JSON | Metin bütünlük hash'i (SHA-256/512) |
| `POST /hash/file` | JSON | Dosya hash'i (SHA-256/512) |
| `POST /hash/check` | JSON | İki hash karşılaştırma |
| `GET /hash/logs` | JSON | Hash kayıtları |
| `POST /integrate/all` | JSON | Uçtan uca tüm güvenlik adımları |
| `POST /package/share` | JSON | Güvenli paket oluşturma (şifrele + imzala) |
| `POST /package/verify` | JSON | Paket doğrulama ve çözme |

## 9. Testleri Çalıştırma

```bash
# Tüm testleri çalıştır (23 test)
pytest tests/ -v

# Sadece entegrasyon testleri
pytest tests/test_final.py -v
```

## 10. Kullanım Senaryosu

1. Tarayıcıda `http://127.0.0.1:8000` adresine gidin.
2. **Oluştur** sekmesinde mesajınızı yazın, isteğe bağlı dosya ekleyin.
3. **Şifrele & İmzala** butonuna tıklayın — güvenlik adımları gösterilir.
4. **Paylaş** sekmesinde oluşturulan JSON paketini kopyalayın veya indirin.
5. Özel anahtarı ayrı güvenli kanal üzerinden alıcıya iletin.
6. Alıcı **Doğrula** sekmesinde paketi yapıştırır, özel anahtarı girer ve doğrulama yapar.
7. **Araçlar** sekmesinden bağımsız olarak AES şifreleme, SHA hash, RSA anahtar üretimi, imzalama, parola hashleme ve Regex doğrulama yapılabilir.
