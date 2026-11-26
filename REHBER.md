# Proje Rehberi

Güncel deney 287.658 satırı değişken süreli 96 pakete ayırıyor. Aynı
saniyedeki tüm kayıtlar aynı pakette kalıyor. Paketlerin 54'ü eğitime, 13'ü
doğrulamaya, 29'u teste gidiyor. Kaynak ve sınıf sayılarına göre seçilen
karışık dağılım ile her kaynakta her bölümde iki sınıfın da örneği var.
Aynı saldırı oturumunun farklı saniyeleri farklı kümelerde bulunabilir.
Sonuçlar [paket deneyinde](results/packets/results.md), önceki zamandan
sonraki zamana yapılan ayrı karşılaştırma [kronolojik deneyde](results/temporal/results.md).
Aşağıdaki rehber ilk rastgele satır bölmesini anlatır.

Bu dosya, kodu okumaya başlamadan önce projenin ne yaptığını ve nasıl
yaptığını anlatıyor. Önerilen okuma sırası en alttaki bölümde.

Kurallar ve makine öğrenmesi deneylerinin özeti [İngilizce ara raporda](report/progress_report.docx).

## 1. Proje ne yapmaya çalışıyor?

Soru şu: **Loglarda saldırı izi bulmak için hangi yöntem daha iyi?**

Dört yaklaşımı **aynı log verisi üzerinde** karşılaştırıyoruz:

| # | Yaklaşım                 | Mantığı                                                                                                   |
| - | -------------------------- | ------------------------------------------------------------------------------------------------------------ |
| 1 | **Sigma kuralları** | İnsanın yazdığı "şu metni görürsen alarm ver" kuralları                                             |
| 2 | **Klasik ML**        | Isolation Forest (etiketsiz), Logistic Regression ve Random Forest (etiketli)                                |
| 3 | **Derin öğrenme**  | Sadece normal loglarla eğitilen autoencoder. Normali iyi geri üretemediği satırlar şüpheli sayılıyor |
| 4 | **LLM**              | 20 satırlık log penceresini yerel Qwen modeline verip "burada saldırı var mı, neden?" diye soruyoruz    |

Her yaklaşım için şunları ölçüyoruz:

- precision, recall, F1 ve yanlış alarm oranı
- **günde kaç yanlış alarm** ürettiği (analistin asıl derdi bu)
- **saldırganın atlatıp atlatamadığı**

## 2. Veri

**AIT Log Data Set V2.0**, `russellmitchell` senaryosu. Sahte bir şirket ağı
kurulmuş, içinde normal kullanıcılar ve script'lenmiş bir saldırgan var.
Saldırganın adımları sırasıyla şunlar:

1. Tarama
2. `dirb` ve `wpscan` ile WordPress sitesine saldırı
3. Webshell yükleme
4. `su`/`sudo` ile root olma
5. DNS üzerinden veri kaçırma (`dnsteal`)

**Her log satırının yanında "bu satır saldırı mı" etiketi var.**

Üç log dosyası kullanıyoruz:

- **apache:** web sunucusu erişim logu
- **auth:** Linux `auth.log`
- **dns:** güvenlik duvarındaki DNS logu

Toplam 287.658 satır, 4 gün.

**Neden satır bazında değerlendiriyoruz?** DNS sızdırma tüm dakikaların
%93'ünde aktif. Dakika pencereleri kullansaydık neredeyse her pencere
"saldırı" olurdu.

## 3. Akış

```
data/ait/ (ham loglar + etiketler)
      │
      ▼
load_ait.py      → her satırı ayrıştırır: zaman, kaynak, alanlar, etiket
      │
      ├──► rules.py     → Sigma kurallarını her satıra uygular   ─┐
      │                                                          │
      ├──► features.py  → her satırdan sayısal özellikler çıkarır│
      │        │                                                 │
      │        ▼                                                 ├─► run_experiment.py
      │    models.py    → IF, LR, RF, Autoencoder eğitir/tahmin  │   (metrikler, tablolar,
      │                                                          │    grafikler, atlatma testi)
      └──► llm.py       → örnek pencereleri Qwen'e sorar        ─┘
                                                                     │
                                                                     ▼
                                                        results/  +  demo.py
```

## 4. Dosya dosya

### `scripts/download_data.py`: veriyi indirir

Zenodo'daki zip 7 GB. Bize lazım olan sadece ~50 MB.

`RemoteFile` sınıfı normal bir dosya gibi davranıyor, ama her `read`
çağrısında sunucudan yalnızca istenen byte'ları istiyor (HTTP "Range"
isteği). Python'un `zipfile` modülü bu sayede zip'in içindekiler listesine
ve istediğimiz dosyalara doğrudan atlayabiliyor.

### `src/load_ait.py`: log ayrıştırma

- `parse_apache`, `parse_auth`, `parse_dns`: her biri bir regex ile satırı
  alanlara böler. Alan adları **Sigma'nın kullandığı isimler**
  (`cs-uri-query`, `sc-status`, `c-useragent` ...), böylece SigmaHQ kuralları
  değiştirilmeden çalışıyor.
- `load_labels`: AIT etiket dosyasını okur. Satırları
  `{"line": 836, "labels": ["dirb", ...]}` biçiminde.
- `load_all()`: üç kaynağı birleştirip zamana göre sıralar.

Her satır şu yapıda bir sözlüğe dönüşüyor:

```python
{"time": ..., "source": "apache", "raw": "<orijinal satır>",
 "fields": {"c-ip": ..., "sc-status": "404", ...}, "attack": ["dirb", ...]}
```

### `rules/`: kurallar (YAML)

- `rules/sigmahq/`: SigmaHQ'dan **hiç değiştirilmeden** alınmış 21 kural.
  Sadece log türüne bakılarak seçildi.

### `src/rules.py`: küçük Sigma motoru

- `match_value`: tek bir alan değeri ile kural değerini karşılaştırır.
  `contains`, `startswith`, `endswith` ve `re` modifier'larını ve `*`
  wildcard'ını destekler.
- `selection_matches`: bir "selection" eşleşiyor mu? Sözlükse tüm alanlar
  eşleşmeli (VE). Kelime listesiyse ham satırda aranır.
- `expand_condition`: `1 of selection_*` ifadesini
  `(selection_a or selection_b)` haline getirir. Sigma da `and`/`or`/`not`
  kullandığı için koşul doğrudan Python ifadesi olarak çalıştırılabiliyor.
- `CorrelationRule`: eşleşen olayları bir alan ve zaman aralığına göre sayar.
- `run_rules`: tüm kuralları tüm satırlara uygular. Hangi kuralın hangi
  satırda alarm verdiğini döndürür.

### `src/features.py`: özellik çıkarımı

Her kaynağın kendi özellik listesi var:

| Kaynak      | Örnek özellikler                                                   |
| ----------- | -------------------------------------------------------------------- |
| apache (23) | URL uzunluğu, durum kodu, user-agent tarayıcı mı, `.php` mi... |
| auth (16)   | hangi program (CRON/su/sudo...), "fail" geçiyor mu, saat...         |
| dns (20)    | sorgu uzunluğu, en uzun etiket, entropi, garip karakter sayısı... |

**Bağlam özellikleri:** `RateCounter` son 60 saniyeyi hatırlar. Mesela "bu
IP son 60 sn'de kaç istek attı" bilgisini verir. Etiket kullanmaz, sadece
zamana bakar.

- `attack_type`: AIT etiketlerini tek bir saldırı türüne indirger (`dirb`,
  `dnsteal`...).
- `make_split`: satırların %70'i eğitim, %30'u test. Her saldırı türü iki
  tarafa da düşsün diye tabakalı bölme yapar.

### `src/models.py`: ML modelleri

Her kaynak için ayrı model eğitiliyor. Hepsinde aynı ön işleme var:
`log(1+x)` ve ardından standartlaştırma.

- `IsolationForestDetector`: etiket görmez. "%5 civarı tuhaf satır vardır"
  varsayımıyla çalışır.
- `SupervisedDetector`: Logistic Regression veya Random Forest.
- `AutoencoderDetector`: PyTorch ile 23→16→4→16→23 boyutlarında küçük bir ağ.
  - Sadece normal satırlarla eğitilir.
  - Eşik değeri, normal satırların hata dağılımının %99'luk dilimi.

### `src/llm.py`: LLM dedektörü

- Yerel Ollama'daki `qwen2.5:14b` modeline 20 satırlık pencere gönderilir.
- `num_predict: 400` yanıt uzunluğunu sınırlar. Bu sınır olmadan model bir
  kez durmadan metin üretip Ollama'yı kilitlemişti.
- Model `{"suspicious_lines": [...], "reason": "..."}` biçiminde JSON döndürür.
- Yanıtlar `results/llm_cache.json` dosyasında saklanır, ikinci çalıştırmada
  model tekrar çağrılmaz.
- LLM çok yavaş olduğu için sadece örnek pencerelerde çalışıyor (41 pencere,
  820 satır).

### `run_experiment.py`: her şeyi çalıştıran ana betik

`main()` fonksiyonu deneyin sırasını gösterir. Modellere bakmak için
`run_ml()`, değerlendirme hesabı için `metrics()`, grafikler için
`save_charts()` fonksiyonunu oku.

1. Logları yükler ve eğitim/test olarak böler.
2. Kuralları çalıştırır.
3. ML modellerini eğitir ve tahmin yapar.
4. Metrikleri hesaplar: genel, kaynak bazında ve saldırı türü bazında.
5. **Atlatma testi:** saldırgan user-agent'ı değiştirirse, yavaş saldırırsa
   veya DNS etiketlerini kısaltırsa ne olur? Bu senaryolar `evade_*`
   fonksiyonlarında.
6. Aynı örneklem üzerinde LLM'i diğer dedektörlerle karşılaştırır.
7. Sonuçları `results/results.md` dosyasına, grafikleri de PNG olarak yazar.

### `demo.py`: terminal demosu

`demo.py`, kayıtlı tahminleri açar ve her satırda hangi dedektörün alarm
verdiğini gösterir. `X` alarm, `.` alarm yok demektir. Örnek komutlar README'de.

## 5. Bilinmesi gereken kavramlar

| Terim                                 | Anlamı                                                                                                                                                                                            |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Precision**                   | Verilen alarmların yüzde kaçı gerçek saldırı?                                                                                                                                               |
| **Recall**                      | Gerçek saldırıların yüzde kaçı yakalandı?                                                                                                                                                  |
| **F1**                          | Precision ve recall'un harmonik ortalaması                                                                                                                                                        |
| **FPR (yanlış alarm oranı)** | Normal satırların yüzde kaçına yanlışlıkla alarm verildi?                                                                                                                                  |
| **Günde yanlış alarm**       | Test setindeki yanlış alarm ÷ 0,3 ÷ 4 gün. FPR %1 küçük görünür ama günde 72.000 satırda ~720 yanlış alarm eder                                                                     |
| **Supervised / unsupervised**   | Etiketle eğitilen / etiket görmeden eğitilen model                                                                                                                                              |
| **Data leakage**                | Test verisindeki bilginin eğitim sırasında modele ulaşması. Rastgele satır bölmesinde aynı olaya ait benzer satırlar eğitim ve test kümelerine düşebilir. |

## 6. Ana bulgular

- **SigmaHQ kuralları:** hiç yanlış alarm vermedi ama sadece `wpscan`'i
  buldu (user-agent'tan).
- **Isolation Forest en kötüsü.** Saldırılar nadir değil (web logunun %69'u
  saldırı), o yüzden saldırıyı "normal" öğreniyor.
- **Random Forest:** Genel test F1 skoru yaklaşık 0,99.
- **Atlatma:**
  - user-agent değiştirmek SigmaHQ tespitini sıfırlıyor
  - ML modelleri bu üç senaryodan etkilenmedi
- **LLM:**
  - eğitimsiz olarak saldırıların %96'sını buldu ve açıklama yazdı
  - yanlış alarm oranı %4,6
  - dakikada yalnızca ~300 satır işliyor (Random Forest'tan ~300.000 kat yavaş)
- **Sonuç:** Kurallar, ML ve LLM farklı yerlerde başarısız oluyor, bu yüzden
  birlikte kullanılmalılar.

## 7. Okuma sırası önerisi

1. `README.md`: genel bakış ve çalıştırma
2. `src/load_ait.py`: veri neye benziyor
3. Bir-iki `rules/sigmahq/*.yml` dosyası: kural formatı
4. `src/rules.py`: kurallar nasıl çalışıyor
5. `src/features.py`: ML'e ne veriliyor
6. `src/models.py`
7. `run_experiment.py`: `main()` fonksiyonundan başla, numaralı adımları takip et
8. `src/llm.py`
9. `results/results.md` ve `report/report.md`

Kendin denemek için:

```bash
python demo.py
python demo.py --attack dirb -n 10
python demo.py --source auth --start "2022-01-24 04:37" --minutes 2 --llm
```
