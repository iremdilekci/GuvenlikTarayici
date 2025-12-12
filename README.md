# GuvenlikTarayici (Security Scanner)

C# Windows Forms ile geliştirilmiş, eğitim amaçlı basit bir “güvenlik tarayıcısı” uygulamasıdır. Seçilen klasörü (alt klasörler dahil) tarar, şüpheli dosyaları tespit eder ve istenirse karantinaya taşır.

## Özellikler
- Klasör seçme
- Alt klasörler dahil tarama
- Şüpheli tespit (uzantı + dosya adı anahtar kelime + küçük exe/scr heuristiği)
- SHA256 hash hesaplama
- Basit blacklist/whitelist (demo)
- ProgressBar ile tarama ilerlemesi
- Karantina (Quarantine) klasörüne taşıma + log.txt kaydı

## Kullanım
1. Uygulamayı çalıştırın.
2. **Klasör Seç / Select Folder** ile taranacak klasörü seçin.
3. **Tara / Scan** butonuna basın.
4. Şüpheli dosya bulunursa **Karantinaya Al / Quarantine** aktif olur, basarak dosyaları `Quarantine` klasörüne taşıyabilirsiniz.

## Notlar
- Bu proje gerçek bir antivirüs değildir; eğitim amaçlı basit bir tarayıcıdır.
- Hash listeleri (blacklist/whitelist) `Form1.cs` içindeki `blacklistHashes` ve `whitelistHashes` koleksiyonlarından yönetilir.

## Gereksinimler
- Visual Studio 2022
- .NET 6 veya .NET 8
