#!/usr/bin/env python3

import requests
import sys

# ANSI colors
RED = "\033[91m"
RESET = "\033[0m"

def check_clickjacking(url):
    try:
        response = requests.get(url, timeout=10)
        headers = response.headers

        print(f"\n[🔍] Analisando: {url}")
        print(f"[ℹ] Status: {response.status_code}\n")

        xfo = headers.get("X-Frame-Options", None)
        csp = headers.get("Content-Security-Policy", None)

        if xfo:
            print(f"[✅] Cabeçalho X-Frame-Options encontrado: {xfo}")
        else:
            print("[⚠] Cabeçalho X-Frame-Options ausente!")

        if csp:
            if "frame-ancestors" in csp:
                print(f"[✅] Política CSP com frame-ancestors: {csp}")
            else:
                print(f"[⚠] CSP presente, mas sem frame-ancestors: {csp}")
        else:
            print("[⚠] Cabeçalho Content-Security-Policy ausente!")

        if not xfo and (not csp or "frame-ancestors" not in csp):
            print(f"\n{RED}[❌] VULNERABILIDADE DE CLICKJACKING DETECTADA!{RESET}\n")
        else:
            print(f"\n{RED}[🛡] Proteções contra clickjacking presentes.{RESET}\n")

    except requests.exceptions.RequestException as e:
        print(f"[ERRO] Falha ao conectar: {e}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: python3 clickjacking_checker.py <URL>")
        sys.exit(1)

    url = sys.argv[1]
    check_clickjacking(url)
