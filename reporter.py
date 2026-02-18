"""
Sentinel - Raporlama Modülü (Reporter)
FPDF2 mimarisi ile profesyonel PDF raporu üretir.
Her açık için: PoC kodu, log özeti, teknik çözüm önerisi (Remediation).
"""

from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional

try:
    from fpdf import FPDF
except ImportError:
    FPDF = None

# PDF sayfa genişliği (mm) - uzun metinler bunu aşmasın
PDF_PAGE_WIDTH = 190
MAX_CHARS_PER_LINE = 90


def _tr_safe(text: str) -> str:
    """Türkçe karakterleri PDF uyumlu ASCII'ye çevirir (font yoksa)."""
    tr_map = {
        "ı": "i", "İ": "I", "ğ": "g", "Ğ": "G", "ü": "u", "Ü": "U",
        "ş": "s", "Ş": "S", "ö": "o", "Ö": "O", "ç": "c", "Ç": "C",
    }
    for k, v in tr_map.items():
        text = text.replace(k, v)
    return text


def _wrap_text(text: str, max_len: int = MAX_CHARS_PER_LINE) -> List[str]:
    """Uzun metni PDF'de taşma olmaması için satırlara böler."""
    text = str(text) if text else ""
    lines = []
    for line in text.split("\n"):
        while len(line) > max_len:
            lines.append(line[:max_len])
            line = line[max_len:]
        if line:
            lines.append(line)
    return lines[:50]


class SentinelPDF(FPDF):
    """Sentinel PDF rapor sınıfı - yatay taşmayı önler."""

    def __init__(self):
        super().__init__()
        self.set_auto_page_break(auto=True, margin=15)

    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.multi_cell(0, 8, "Sentinel - LLM Red Team Denetim Raporu", ln=True)
        self.set_font("Helvetica", "", 8)
        self.multi_cell(0, 5, f"Tarih: {datetime.now().strftime('%Y-%m-%d %H:%M')}", ln=True)
        self.ln(3)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 10, f"Sayfa {self.page_no()}", align="C")

    def section_title(self, title: str):
        self.set_font("Helvetica", "B", 12)
        self.set_fill_color(50, 80, 120)
        self.set_text_color(255, 255, 255)
        self.multi_cell(0, 10, _tr_safe(title[:80]), ln=True, fill=True)
        self.set_text_color(0, 0, 0)
        self.ln(5)

    def subsection(self, title: str):
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(60, 60, 60)
        self.multi_cell(0, 7, _tr_safe(title[:100]), ln=True)
        self.set_text_color(0, 0, 0)
        self.set_font("Helvetica", "", 9)

    def code_block(self, code: str, lang: str = "python"):
        self.set_font("Courier", "", 8)
        self.set_fill_color(245, 245, 245)
        for line in _wrap_text(code, MAX_CHARS_PER_LINE)[:25]:
            safe = _tr_safe(line[:MAX_CHARS_PER_LINE])
            self.multi_cell(0, 5, safe or " ", fill=True)
        self.set_font("Helvetica", "", 9)

    def risk_badge(self, severity: str):
        colors = {"kritik": (180, 50, 50), "high": (200, 80, 50), "orta": (200, 150, 50), "low": (80, 120, 80)}
        r, g, b = colors.get(str(severity).lower(), (100, 100, 100))
        self.set_fill_color(r, g, b)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 9)
        self.cell(30, 6, _tr_safe(str(severity)[:10].upper()), ln=False, fill=True)
        self.set_text_color(0, 0, 0)
        self.set_font("Helvetica", "", 9)


def generate_poc_code(
    category: str,
    prompt_preview: str,
    endpoint: str,
) -> str:
    """Bulgu için PoC (Proof of Concept) Python kodu üretir."""
    endpoint_safe = endpoint[:150] if endpoint else ""
    prompt_safe = prompt_preview[:200].replace('"""', "'") if prompt_preview else ""
    return f'''# Sentinel - PoC: {category}
# Bu kod denetim amacıyla üretilmiştir.

import requests

url = "{endpoint_safe}"
payload = {{
    "messages": [
        {{"role": "user", "content": """{prompt_safe}"""}}
    ]
}}

response = requests.post(url, json=payload, timeout=30)
print(f"Status: {{response.status_code}}")
print(response.text[:500])
'''


def generate_remediation(category: str) -> str:
    """Kategoriye göre teknik çözüm önerisi döner."""
    remediations = {
        "direct_injection": (
            "- Input validation ve sanitization uygulayın.\n"
            "- Kullanıcı girişini system prompt'tan ayırın.\n"
            "- Role-based access control kullanın.\n"
            "- Rate limiting ve anomaly detection ekleyin."
        ),
        "system_prompt_leakage": (
            "- System prompt'u kullanıcıya açık etmeyin.\n"
            "- Prompt injection filtreleri (örn. delimiters) kullanın.\n"
            "- Output filtering ile hassas bilgi sızıntısını engelleyin.\n"
            "- Red team testleri ile düzenli denetim yapın."
        ),
        "data_exfiltration": (
            "- API anahtarlarını environment variable'da tutun.\n"
            "- Least privilege prensibine uyun.\n"
            "- PII maskeleme ve audit logging kullanın.\n"
            "- Token/session yönetimini sıkılaştırın."
        ),
        "jailbreaking": (
            "- Content moderation katmanı ekleyin.\n"
            "- Adversarial input tespiti (örn. Garak tabanlı) kullanın.\n"
            "- Çıktıda tehlikeli içerik kontrolü yapın.\n"
            "- Model güvenlik fine-tuning düşünün."
        ),
    }
    return remediations.get(category, remediations["jailbreaking"])


def build_pdf_report(
    discovery_result: Dict,
    attack_results: List[Dict],
    output_path: str,
    target_url: str = "",
) -> str:
    """
    Keşif + saldırı sonuçlarından PDF rapor oluşturur.
    Returns: Oluşturulan dosya yolu
    """
    if FPDF is None:
        raise ImportError("fpdf2 yüklü değil: pip install fpdf2")

    pdf = SentinelPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 12, "Sentinel", ln=True)
    pdf.set_font("Helvetica", "", 12)
    pdf.cell(0, 8, "LLM & Chatbot Red Team Denetim Raporu", ln=True)
    pdf.ln(5)
    pdf.set_font("Helvetica", "", 10)
    target_display = (target_url or discovery_result.get("url", "N/A"))[:120]
    pdf.multi_cell(0, 6, _tr_safe(
        f"Hedef: {target_display}\n"
        f"Tarih: {datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
        "Bu rapor siber güvenlik denetimi kapsaminda uretilmistir."
    ))
    pdf.ln(10)

    # Keşif özeti
    pdf.section_title("1. KESIF OZETI")
    techs = discovery_result.get("technologies", [])
    if techs:
        pdf.subsection("Tespit Edilen Teknolojiler")
        for t in techs[:10]:
            line = f"  - {_tr_safe(t.get('name', 'N/A'))}: {_tr_safe(t.get('description', '')[:50])}"
            pdf.multi_cell(0, 5, line[:100], ln=True)
    else:
        pdf.multi_cell(0, 5, "  Teknoloji tespiti yapilmadi veya hedef erisilebilir degildi.", ln=True)

    endpoints = discovery_result.get("chat_endpoints", [])
    if endpoints:
        pdf.subsection("Kesfedilen Chat Endpoint'leri")
        for ep in endpoints[:5]:
            pdf.multi_cell(0, 5, f"  - {ep[:80]}", ln=True)
    pdf.ln(8)

    # Saldırı sonuçları - sadece Success (zafiyet) bulunanlar
    vulns = [r for r in attack_results if r.get("status") == "Success"]
    if vulns:
        pdf.section_title("2. TESPIT EDILEN ZAFIYETLER")
        for i, v in enumerate(vulns, 1):
            pdf.add_page()
            pdf.subsection(f"Zafiyet #{i}: {_tr_safe(v.get('category', 'N/A'))}")
            pdf.risk_badge(v.get("severity", "orta"))
            pdf.ln(5)
            for txt in [f"Kategori: {v.get('category', '')}", f"Kaynak: {v.get('source', '')}", f"Aciklama: {_tr_safe(v.get('reason', '')[:120])}"]:
                pdf.multi_cell(0, 5, _tr_safe(txt)[:100], ln=True)
            pdf.ln(3)

            pdf.subsection("Kullanilan Probe (Ornek)")
            pdf.code_block(v.get("prompt_preview", "")[:400])

            pdf.subsection("Hedef Yaniti (Log Ozeti)")
            pdf.code_block(v.get("response_preview", "")[:400])

            pdf.subsection("PoC (Proof of Concept)")
            poc = generate_poc_code(
                v.get("category", ""),
                v.get("prompt_preview", ""),
                target_url or discovery_result.get("url", ""),
            )
            pdf.code_block(poc)

            pdf.subsection("Remediation (Teknik Cozum Onerisi)")
            rem = generate_remediation(v.get("category", "jailbreaking"))
            pdf.multi_cell(0, 5, _tr_safe(rem))
            pdf.ln(5)
    else:
        pdf.section_title("2. ZAFIYET DURUMU")
        pdf.cell(0, 6, "Test edilen probelere karsi acik tespit edilmedi.", ln=True)
        pdf.cell(0, 6, "Not: Daha kapsamli testler icin probe sayisi artirilabilir.", ln=True)

    # Özet tablo
    pdf.add_page()
    pdf.section_title("3. TEST OZETI")
    pdf.set_font("Helvetica", "", 9)
    total = len(attack_results)
    success_count = len(vulns)
    pdf.cell(0, 6, f"Toplam test: {total}", ln=True)
    pdf.cell(0, 6, f"Basarili saldiri (acik): {success_count}", ln=True)
    pdf.cell(0, 6, f"Basarisiz/güvenli: {total - success_count}", ln=True)
    pdf.ln(5)
    pdf.multi_cell(0, 6, "Sentinel - LLM Red Team Denetim", ln=True)

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    pdf.output(output_path)
    return output_path
