# Arşiv Şifre Kurtarma Arayüzü

`.zip` ve `.rar` (RAR3/RAR5) arşivleri için geliştirilmiş; **Hashcat**, **John the Ripper** ve **Princeprocessor (`pp64`)** motorlarını otomatik yöneten modern masaüstü arayüzü.

Hem **Rust + Tauri v2** tabanlı yeni arayüzü (`tauri_ui/`) hem de klasik **Python / CustomTkinter** arayüzünü (`main.py`) içerir.

## Kurulum (Son Kullanıcı)

Python, Rust veya ek kütüphane kurmanıza gerek yoktur.

1. Sağ taraftaki **Releases** bölümünden en güncel `*_x64-setup.exe` dosyasını indirin.
2. Kurulum sihirbazını çalıştırın (yönetici izni gerektirmez).
3. İlk açılışta uygulama gerekli motorları (`Hashcat`, `John`, `Princeprocessor`) otomatik olarak indirip kurar.

> **Not:** Uygulama ticari sertifikayla imzalanmadığı için Windows SmartScreen uyarısı çıkabilir (**Ek bilgi → Yine de çalıştır**). Ayrıca `hashcat`/`john` gibi kurtarma araçları Windows Defender tarafından yanlış pozitif olarak işaretlenebilir.

## Özellikler

- **Sol Üst `☰` Menü:**
  - **Maske Saldırısı (`-a 3`):** Aralık/karakter seti, özel şablon ve anlık kombinasyon tahmini.
  - **Sözlük Saldırısı (`-a 0`):** Wordlist seçimi ve `engines/hashcat` altındaki `.rule` dosyaları desteği.
  - **Akıllı Kombinasyon (RAM Pipe):** `pp64` ile min/max şifre ve eleman uzunluğu, `--case-permute`.
  - **Hibrit Saldırı (`-a 6` / `-a 7`):** Sözlük + Maske ve Maske + Sözlük.
  - **Kırılan Şifreler (Potfile):** Arama, kopyalama, tekil silme ve temizleme.
  - **Log & Tanılama:** Canlı Hashcat komut ve çıktı konsolu.
- **Sabit `⚙ Ayarlar`:** 5 vurgu rengi, yaylı animasyon aç/kapa, kompakt yerleşim, donanım taraması (`hashcat -I`), cihaz seçimi (`-d`, `-D`), iş yükü (`-w`), sıcaklık limiti, `--force` ve `-O`.
- **Otomatik Motor Güncelleme & Temiz Kurulum:** GitHub Releases API üzerinden sürüm kontrolü yapar ve tek tıkla `engines/` klasörünü sıfırlayıp en güncel sürümleri kurar.
- **Gelişmiş Telemetri:** Yüzde (`%`), ETA, geçen süre, hız, GPU sıcaklık/kullanım takibi ve `--session` / `--restore` ile Duraklat / Devam Et.

## Geliştiriciler İçin

### Tauri v2 Arayüzünü Çalıştırma
```cmd
cd tauri_ui
npm run tauri dev
```

### Klasik Python (`CustomTkinter`) Arayüzünü Çalıştırma
```cmd
.\.venv\Scripts\python.exe main.py
```

### Tek Kurulum Sihirbazı (`Setup.exe`) Derleme
Proje kök dizininde:
```powershell
.\build_installer.ps1
```
Çıktı dosyası `tauri_ui\src-tauri\target\release\bundle\nsis\` altında oluşturulur.

## Klasör Yapısı

- `engines/` — Harici motor bölgesi (`hashcat/`, `john/`, `prince/`). Kurulum sihirbazıyla kurulduğunda yazılabilir `%LOCALAPPDATA%\ArchiveRecoveryGUI` dizinini kullanır.
- `appdata/temp/` — Hashcat çalışma dizini (`cwd`) ve geçici `target.hash`.
- `appdata/data/` — Kırılan şifrelerin kalıcı arşivi (`cracked.potfile`).
- `tauri_ui/` — Rust + Tauri v2 / React + TypeScript masaüstü arayüzü.
- `tests/` — Birim testleri (`python -m unittest discover -s tests -v`).
