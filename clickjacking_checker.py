#!/usr/bin/env python3
"""
Ferramenta avançada de detecção de clickjacking com PoC básica.
Dependências: requests, selenium, webdriver-manager, beautifulsoup4, regex.
Instalação: pip install requests selenium webdriver-manager beautifulsoup4 regex
"""

import requests
import sys
import re
from bs4 import BeautifulSoup
import tempfile
import os
import time
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from webdriver_manager.chrome import ChromeDriverManager

RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"

def fetch_with_sec_fetch(url):
    """Dispara uma requisição imitando um iframe cross-site."""
    headers = {
        "Sec-Fetch-Site": "cross-site",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "iframe"
    }
    try:
        r = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
        return r.status_code, r.text
    except Exception:
        return None, None

def detect_frame_busting(html):
    """Procura padrões comuns de frame busting em scripts JavaScript."""
    patterns = [
        r"top\.location\s*=\s*self\.location",
        r"parent\.location\s*=\s*self\.location",
        r"if\s*\(\s*top\s*!=\s*self\s*\)\s*top\.location\s*=\s*self\.location",
        r"if\s*\(\s*top\s*!=\s*self\s*\)\s*parent\.location\s*=\s*self\.location"
    ]
    soup = BeautifulSoup(html, "html.parser")
    scripts = " ".join([script.get_text() for script in soup.find_all("script")])
    for pat in patterns:
        if re.search(pat, scripts, re.IGNORECASE):
            return True
    return False

def test_iframe(url, nested=False):
    """Testa renderização em iframe simples ou duplo usando Selenium."""
    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--no-sandbox")
    driver = None
    tmp_file = None
    try:
        driver = webdriver.Chrome(ChromeDriverManager().install(), options=opts)
        if nested:
            # HTML com iframe duplo
            html_code = f"""<html><body>
            <iframe srcdoc="<iframe src='{url}' width='800' height='600' id='inner'></iframe>" width="800" height="600" id="outer"></iframe>
            </body></html>"""
        else:
            html_code = f"""<html><body>
            <iframe src="{url}" width="800" height="600" id="testframe"></iframe>
            </body></html>"""
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".html") as f:
            f.write(html_code)
            tmp_file = f.name
        driver.get("file://" + tmp_file)
        time.sleep(3)
        if nested:
            outer = driver.find_element(By.ID, "outer")
            driver.switch_to.frame(outer)
            inner = driver.find_element(By.ID, "inner")
            driver.switch_to.frame(inner)
        else:
            frame = driver.find_element(By.ID, "testframe")
            driver.switch_to.frame(frame)
        inner_url = driver.execute_script("return document.location.href")
        page_source = driver.page_source
        # Considera bloqueado se a URL é vazia/about:blank ou o HTML é muito pequeno
        if not inner_url or inner_url == "about:blank" or len(page_source) < 200:
            return False
        return True
    except Exception:
        return None
    finally:
        if driver:
            driver.quit()
        if tmp_file and os.path.exists(tmp_file):
            os.remove(tmp_file)

def check_clickjacking(url):
    print(f"[🔍] Analisando {url}\n")

    # Requisição normal e cabeçalhos
    try:
        resp = requests.get(url, timeout=10, allow_redirects=True)
        headers = resp.headers
        status = resp.status_code
        print(f"[ℹ️] Status HTTP: {status}")
    except Exception as exc:
        print(f"{RED}[ERRO] Falha ao conectar: {exc}{RESET}")
        return

    xfo = headers.get("X-Frame-Options")
    csp = headers.get("Content-Security-Policy")
    protection_headers = False
    if xfo:
        if xfo.upper() in ("DENY", "SAMEORIGIN", "ALLOW-FROM"):
            protection_headers = True
            print(f"[✅] X-Frame-Options: {xfo}")
        else:
            print(f"[⚠️] X-Frame-Options inválido: {xfo}")
    else:
        print("[⚠️] X-Frame-Options ausente")

    if csp:
        if "frame-ancestors" in csp.lower():
            protection_headers = True
            print(f"[✅] Content-Security-Policy com frame-ancestors: {csp}")
        else:
            print(f"[⚠️] CSP presente mas sem frame-ancestors: {csp}")
    else:
        print("[⚠️] Content-Security-Policy ausente")

    # Teste Sec-Fetch-Dest
    sf_status, body = fetch_with_sec_fetch(url)
    if sf_status:
        if sf_status >= 400:
            print(f"[✅] Servidor rejeitou requisição com Sec-Fetch-Dest: iframe (status {sf_status})")
        else:
            print(f"[⚠️] Servidor aceitou requisição com Sec-Fetch-Dest: iframe (status {sf_status}) – possível vulnerabilidade")

    # Procurar frame busting
    frame_bust = detect_frame_busting(body or resp.text)
    if frame_bust:
        print("[✅] Script de frame busting detectado no HTML")
    else:
        print("[⚠️] Nenhum frame busting detectado no HTML")

    # Teste em iframe simples e duplo
    single_iframe = test_iframe(url, nested=False)
    double_iframe = test_iframe(url, nested=True)

    if single_iframe is None:
        print("[ℹ️] Selenium não conseguiu testar iframe (veja logs)")
    else:
        print(f"[ℹ️] Página carregou em iframe simples? {'Sim' if single_iframe else 'Não'}")

    if double_iframe is None:
        pass
    else:
        print(f"[ℹ️] Página carregou em iframe duplo? {'Sim' if double_iframe else 'Não'}")

    # Veredicto final
    vulnerable = False
    # Regra: vulnerável se carrega em iframe simples ou duplo E não há proteção robusta
    if ((single_iframe or double_iframe) and not protection_headers):
        vulnerable = True
    if vulnerable:
        print(f"\n{RED}[❌] VULNERABILIDADE DE CLICKJACKING DETECTADA!{RESET}\n")
    else:
        print(f"\n{RED}[🛡️] Proteções contra clickjacking presentes ou evasões foram bloqueadas.{RESET}\n")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: python3 clickjack_advanced.py <URL>")
        sys.exit(1)
    check_clickjacking(sys.argv[1])
