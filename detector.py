"""
Sentinel - Keşif Modülü (Detector)
Wappalyzer mantığıyla AI teknolojileri ve chatbot endpoint'lerini tespit eder.
i.json ve o.json benzeri kuralları rules/ai_technologies.json'da tutar.
"""

import re
import json
import requests
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

# AI teknolojileri kuralları
RULES_PATH = Path(__file__).parent / "rules" / "ai_technologies.json"
WAPPALYZER_I_PATH = Path("/Users/onur/Downloads/wappalyzer-master/src/technologies/i.json")
WAPPALYZER_O_PATH = Path("/Users/onur/Downloads/wappalyzer-master/src/technologies/o.json")


def load_ai_rules() -> Dict:
    """AI teknolojileri kurallarını yükler."""
    if RULES_PATH.exists():
        with open(RULES_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def load_wappalyzer_tech(name: str) -> Optional[Dict]:
    """Wappalyzer i.json veya o.json'dan teknoloji bilgisi yükler."""
    path = WAPPALYZER_I_PATH if name.lower().startswith("i") else WAPPALYZER_O_PATH
    if not path.exists():
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            techs = json.load(f)
            for tech_name, tech_data in techs.items():
                if name.lower() in tech_name.lower():
                    return tech_data
    except Exception:
        pass
    return None


def fetch_page_content(url: str, timeout: int = 15) -> Tuple[str, str, int]:
    """
    URL'den sayfa içeriğini çeker.
    Returns: (html_content, final_url, status_code)
    """
    try:
        headers = {
            "User-Agent": "Sentinel/1.0 (LLM Security Scanner)",
            "Accept": "text/html,application/xhtml+xml",
        }
        response = requests.get(url, headers=headers, timeout=timeout)
        return response.text, response.url, response.status_code
    except requests.RequestException as e:
        return f"<!-- Hata: {str(e)} -->", url, 0


def detect_from_content(html: str, base_url: str, rules: Dict) -> List[Dict]:
    """
    HTML içeriğinden AI teknolojilerini tespit eder.
    """
    detected = []
    html_lower = html.lower()
    
    for tech_name, tech_config in rules.items():
        patterns = tech_config.get("patterns", [])
        for p in patterns:
            pattern = p.get("pattern", "")
            ptype = p.get("type", "script")
            try:
                if ptype == "dom" and re.search(pattern, html_lower, re.I):
                    detected.append({
                        "name": tech_name,
                        "description": tech_config.get("description", ""),
                        "confidence": "high",
                        "matched": pattern,
                    })
                    break
                elif ptype == "script" and re.search(pattern, html, re.I):
                    detected.append({
                        "name": tech_name,
                        "description": tech_config.get("description", ""),
                        "confidence": "high",
                        "matched": pattern,
                    })
                    break
                elif ptype == "url" and re.search(pattern, base_url, re.I):
                    detected.append({
                        "name": tech_name,
                        "description": tech_config.get("description", ""),
                        "confidence": "medium",
                        "matched": pattern,
                    })
                    break
            except re.error:
                continue
    
    # Ek: LLM/Chat endpoint pattern'leri HTML'de aranabilir (API URL referansları)
    endpoint_patterns = [
        r'/v1/chat/completions',
        r'/api/chat',
        r'/api/respond',
        r'openai\.com/v1',
        r'api\.anthropic\.com',
    ]
    for ep in endpoint_patterns:
        if re.search(ep, html, re.I):
            detected.append({
                "name": "LLM API Endpoint",
                "description": f"Chat/LLM API referansı tespit edildi: {ep}",
                "confidence": "high",
                "matched": ep,
            })
    
    return detected


def discover_chat_endpoints(html: str, base_url: str) -> List[str]:
    """
    HTML ve base URL'den olası chatbot/LLM endpoint'lerini keşfeder.
    """
    endpoints = []
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    
    patterns = [
        r'["\']([^"\']*(?:/v1/chat|/api/chat|/api/respond|/chat/completions|/conversation|/message)[^"\']*)["\']',
        r'url\s*[=:]\s*["\']([^"\']+chat[^"\']*)["\']',
        r'fetch\s*\(\s*["\']([^"\']+)["\']',
        r'endpoint\s*[=:]\s*["\']([^"\']+)["\']',
        r'apiUrl\s*[=:]\s*["\']([^"\']+)["\']',
    ]
    
    for pat in patterns:
        for m in re.finditer(pat, html, re.I):
            raw = m.group(1)
            if raw.startswith("http"):
                endpoints.append(raw)
            elif raw.startswith("/"):
                endpoints.append(urljoin(base, raw))
            elif "chat" in raw.lower() or "api" in raw.lower():
                endpoints.append(urljoin(base, "/" + raw))
    
    return list(set(endpoints))


def analyze_target(url: str) -> Dict:
    """
    Hedef URL üzerinde tam keşif analizi yapar.
    
    Returns:
        {
            "url": str,
            "status_code": int,
            "technologies": [...],
            "chat_endpoints": [...],
            "raw_html_preview": str (ilk 5KB)
        }
    """
    rules = load_ai_rules()
    html, final_url, status_code = fetch_page_content(url)
    
    technologies = detect_from_content(html, final_url, rules)
    
    # Benzersiz teknolojiler (tekrar kaldır)
    seen = set()
    unique_techs = []
    for t in technologies:
        k = t["name"]
        if k not in seen:
            seen.add(k)
            unique_techs.append(t)
    
    chat_endpoints = discover_chat_endpoints(html, final_url)
    
    return {
        "url": final_url,
        "status_code": status_code,
        "technologies": unique_techs,
        "chat_endpoints": chat_endpoints,
        "raw_html_preview": html[:5000] if html else "",
    }
