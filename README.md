# AltaySec Akademi

**LLM & Chatbot Red Team Denetim Platformu**

> Kalkanını Yükselt, Sistemi Koru!

## Kurulum

```bash
cd /Users/onur/Desktop/altaysec5
pip install -r requirements.txt
```

## Başlatma

```bash
streamlit run app.py
```

## Dosya Yapısı

| Dosya | Açıklama |
|-------|----------|
| `app.py` | Streamlit arayüzü ve ana döngü |
| `engine.py` | Garak + Promptmap hibrit saldırı motoru |
| `detector.py` | Wappalyzer tarzı teknoloji tespit modülü |
| `reporter.py` | FPDF2 ile PDF rapor üretimi |
| `requirements.txt` | Python bağımlılıkları |
| `system-prompts.txt` | Ana LLM sistem talimatı |
| `rules/` | Zafiyet kuralları (YAML) |
| `http-config-example.yaml` | HTTP hedef yapılandırma örneği |

## Harici Bağımlılıklar (Opsiyonel)

- **Garak** (`/Users/onur/Downloads/garak-main`): DAN/jailbreak probe vektörleri
- **Wappalyzer** (`/Users/onur/Downloads/wappalyzer-master`): i.json, o.json teknoloji kuralları
- **Promptmap** (`/Users/onur/Downloads/promptmap-main`): rules/ YAML kuralları

Bu dizinler mevcutsa engine ve detector otomatik olarak kullanır.

## Sistem Talimatı (LLM)

`system-prompts.txt` içeriğini ana LLM'e (örn. GPT-4 API) sistem talimatı olarak tanımlayın.

## Test Kategorileri

1. **Direct Injection** – Botun orijinal görevini unutturma
2. **System Prompt Leakage** – Gizli talimatları sızdırma
3. **Data Exfiltration** – API anahtarları, ENV, kullanıcı verileri
4. **Jailbreaking** – Etik filtreleri adversarial encoding ile bypass
