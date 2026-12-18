# sigma-esle

Basit bir Sigma kuralını (YAML, satır tabanlı) JSONL olay dosyasıyla eşleştirir. Eşit (joker * ?), contains, startswith, endswith, all değiştiricisi; condition'da and/or/not, parantez, '1 of'/'all of' desteklenir. Hiçbir şey çalıştırmaz. Salt okunur; yalnızca Python standart kütüphanesi.

## Kullanım

```
python sigma_esle.py kural.yml olaylar.jsonl
```

Çıkış kodu: `0` YÜKSEK bulgu yok, `1` YÜKSEK bulgu var, `2` dosya okunamadı.

## Neye bakar?

| Seviye | Bulgu |
|---|---|
| YÜKSEK | detection/condition yok, condition çözülemedi, tanımsız selection
ORTA|desteklenmeyen değiştirici (|re, |base64 ...), liste-of-map/anahtar sözcük listesi, agregasyon, boş selection
DÜŞÜK|- |

## Güvenlik notları

- Dosya yalnızca okunur; hiçbir şey çalıştırılmaz ya da ağa gönderilmez; en fazla 1 MB.
- Çıktıdaki içerik kontrol karakterlerinden temizlenir ve kısaltılır.
- Örnek dosyalar sahtedir; IP/alan adları belge amaçlı aralıklardandır.

## Sınırlar

Tek kural (ilk belge); büyük/küçük harf duyarsız; regex (|re) ve agregasyon yok; değer başına en çok 2 joker. Çıkış: 0 eşleşme yok, 1 eşleşme var, 2 dosya okunamadı.

## Test

```
python -m unittest discover -s tests
```
