# Modern Arşiv Şifre Kurtarma Arayüzü (Prototip 1)

Windows için Python 3.11+ ve `customtkinter` tabanlı, `.zip` ve `.rar` (RAR3/RAR5) arşivleri için modern şifre kurtarma arayüzü.

## Kurulum (Windows)

```bash
pip install -r requirements.txt
python main.py
```

## Klasör Yapısı

- `engines/` — Salt okunur motor bölgesi (`hashcat/`, `john/`, `prince/`). İlk açılışta eksik motorlar otomatik indirilir.
- `appdata/temp/` — Hashcat çalışma dizini (`cwd`) ve geçici `target.hash`.
- `appdata/data/` — Kırılan şifrelerin kalıcı arşivi (`cracked.potfile`).
