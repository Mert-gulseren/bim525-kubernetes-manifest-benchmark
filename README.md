# BIM 525 yerel Kubernetes manifest taraması

Ubuntu/WSL terminalinde çalıştır. ZIP'i aç ve terminalde bu klasöre geç. Ölçümleri WSL'nin kendi dosya sisteminde yapmak için klasörü ev dizinine kopyalayabilirsin. Checkov ve Kubescape aynı 11 hatalı ve 11 karşılık manifestini statik olarak tarar. Minikube veya Docker gerekmiyor.

İlk kurulum (Checkov için Python sanal ortamı, Kubescape için resmi CLI yükleyicisi):

```bash
sudo apt update
sudo apt install -y python3-venv curl
python3 -m venv .venv
source .venv/bin/activate
python -m pip install checkov
curl -fL https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh -o kubescape-install.sh
less kubescape-install.sh
bash kubescape-install.sh
export PATH="$HOME/.kubescape/bin:$PATH"
checkov --version
kubescape version
```

`less` ekranından çıkmak için `q` tuşuna bas. İki sürüm komutu da çıktı verince aşağıdaki ölçüm komutlarına geç. Paketi başka bir oturumda açarsan önce tekrar `source .venv/bin/activate` ve PATH satırını çalıştır. Kurulum için internet gerekir.

```bash
kubescape download artifacts --output ./policies
python3 run_benchmark.py --smoke
python3 run_benchmark.py --runs 10
explorer.exe .
```

Ön kontrol bir hata gösterirse asıl ölçüme geçmeden terminal çıktısını paylaş. Asıl koşu, her araç ve manifest grubu için bir ısınma ve on zamanlı tekrar yapar. Isınma süreleri özet istatistiklere girmez. Program süreç başlatma ve rapor üretimini dahil ederek geçen süreyi ölçer. Kurulum ve kural indirme sürenin dışındadır. Dört koşulun sırası tekrarlar arasında değişir. Ölçüm boyunca diğer ağır işlemleri kapat.

Bittiğinde klasörde oluşan `bim525-sonuclar-*.zip` dosyasını sohbete yükle. JSON raporları, komutlar, araç sürümleri, giriş dosyası özetleri, ham süreler ve medyan/IQR bu arşivde olur. Paketin ölçümleri yalnızca verilen YAML dosyalarına yöneliktir. Dosyaları kümeye uygulama.

## Tespit başarımının çıkarılması

Her senaryoda yalnızca etiketlenen hedef sorun değerlendirilir. Kural kimliği ve kaynak/alan eşleşmesi, iki varyantın JSON raporlarından gerekçeli olarak kaydedilir. Varyantta hedefle ilgisiz bir uyarı, o senaryonun yanlış pozitifi sayılmaz. Boş veya eksik bir rapor da tespit yokluğu kanıtı değildir. Kural kapsamı ve değerlendirilmemiş kaynaklar ayrı kaydedilir. Sonuçlar yalnızca bu 22 sentetik örnek, kullanılan kurallar ve sürümler için geçerlidir.

Resmi belgeler: [Checkov kurulumu](https://www.checkov.io/1.Welcome/Quick%20Start.html), [Kubescape kurulumu ve yerel politika dosyaları](https://kubescape.io/docs/install-cli/).
