from urllib.parse import urlparse
import joblib
import re
import requests

# 1. Carregar o modelo de Machine Learning treinado (Random Forest)
modelo = joblib.load("model/phishing_model.pkl")

# 2. Chave de API do VirusTotal
import os
from dotenv import load_dotenv

load_dotenv()
API_KEY = os.getenv("VIRUSTOTAL_API_KEY")


def url_valida(url):
    url = url.strip()

    if not url:
        return False

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    dominio = parsed.hostname

    if not dominio:
        return False

    if " " in url or "." not in dominio:
        return False

    if dominio.startswith(".") or dominio.endswith("."):
        return False

    return True


def extrair_caracteristicas(url):
    """Extrai 37 atributos estruturais e léxicos da URL para o modelo ML."""
    url_lower = url.lower()

    if not url_lower.startswith("http://") and not url_lower.startswith(
        "https://"
    ):
        url_parseada = "http://" + url_lower
    else:
        url_parseada = url_lower

    parsed = urlparse(url_parseada)
    dominio = parsed.netloc

    return [
        len(url_lower),
        url_lower.count("."),
        url_lower.count("-"),
        url_lower.count("/"),
        url_lower.count("@"),
        url_lower.count("?"),
        url_lower.count("="),
        sum(c.isdigit() for c in url_lower),
        # Protocolos de Segurança
        1 if url_lower.startswith("https") else 0,
        1 if url_lower.startswith("http") else 0,
        # Presença de Endereço IP numérico
        1 if bool(re.search(r"\d+\.\d+\.\d+\.\d+", url_lower)) else 0,
        # Análise do Domínio
        len(dominio),
        dominio.count("."),
        sum(c.isdigit() for c in dominio),
        # Extensões de domínio suspeitas
        int(".ru" in url_lower),
        int(".tk" in url_lower),
        int(".ml" in url_lower),
        int(".ga" in url_lower),
        int(".xyz" in url_lower),
        # Termos de Engenharia Social
        int("login" in url_lower),
        int("secure" in url_lower or "seguro" in url_lower),
        int("verify" in url_lower or "verifique" in url_lower),
        int("bank" in url_lower or "banco" in url_lower),
        int("update" in url_lower or "atualizacao" in url_lower),
        int("free" in url_lower or "gratis" in url_lower),
        int("premio" in url_lower),
        int("bonus" in url_lower),
        int("win" in url_lower),
        int("gift" in url_lower),
        int("password" in url_lower),
        int("conta" in url_lower),
        int("urgente" in url_lower),
        # Padrões de Ofuscação e Risco
        1 if len(url_lower) > 80 else 0,
        1 if url_lower.count("-") > 3 else 0,
        1 if sum(c.isdigit() for c in url_lower) > 5 else 0,
        1 if dominio.count(".") > 2 else 0,
        1 if dominio.count(".") == 1 and len(dominio.split(".")[0]) > 10 else 0,
    ]

def verificar_virustotal(url):
    import time

    import base64

    url_id = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8").rstrip("=")

    headers = {"x-apikey": API_KEY}

    try:
        resposta = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=10
        )

        if resposta.status_code == 200:
            atributos = resposta.json()["data"]["attributes"]
            estatisticas = atributos.get("last_analysis_stats", {})

            if estatisticas:
                alertas = (
                    estatisticas.get("malicious", 0)
                    + estatisticas.get("suspicious", 0)
                )

                print("VIRUSTOTAL: relatório existente")
                print("ALERTAS:", alertas)

                return alertas, f"Relatório existente: {alertas} alertas"

    except (requests.RequestException, KeyError, ValueError, TypeError):
        pass

    url_api = "https://www.virustotal.com/api/v3/urls"
    headers = {"x-apikey": API_KEY}

    try:
        resposta = requests.post(
            url_api,
            headers=headers,
            data={"url": url},
            timeout=10
        )

        if resposta.status_code != 200:
            print("Erro VirusTotal:", resposta.status_code)
            print("Detalhes do erro:", resposta.text)
            return None, "Consulta ao VirusTotal indisponível"

        analise_id = resposta.json()["data"]["id"]
        consulta_url = (
            f"https://www.virustotal.com/api/v3/analyses/{analise_id}"
        )

        for tentativa in range(15):
            resposta = requests.get(
                consulta_url,
                headers=headers,
                timeout=10
            )

            if resposta.status_code != 200:
                return None, "Erro ao consultar análise do VirusTotal"

            dados = resposta.json()["data"]["attributes"]
            status = dados.get("status")

            print("STATUS VIRUSTOTAL:", status)

            if status == "completed":
                stats = dados.get("stats", {})
                alertas = (
                    stats.get("malicious", 0)
                    + stats.get("suspicious", 0)
                )

                return alertas, (
                    f"Análise concluída: {alertas} alertas no VirusTotal"
                )

            time.sleep(2)

        return None, "Análise do VirusTotal ainda não concluída"

    except requests.RequestException:
        return None, "Falha na comunicação com o VirusTotal"
    except (KeyError, ValueError, TypeError):
        return None, "Resposta inválida do VirusTotal"



def gerar_motivos(url, alertas_virustotal):
    """Gera explicações em português sobre os riscos identificados (IA Explicável / XAI)."""
    url_lower = url.lower()
    motivos = []

    if alertas_virustotal > 0:
        motivos.append(
            f"Identificado como malicioso por {alertas_virustotal} motores de segurança no VirusTotal."
        )

    if bool(re.search(r"\d+\.\d+\.\d+\.\d+", url_lower)):
        motivos.append(
            "Uso de endereço IP numérico direto no lugar de um nome de domínio regular."
        )

    palavras_chave = [
        "login",
        "secure",
        "seguro",
        "verify",
        "verifique",
        "bank",
        "banco",
        "update",
        "atualizacao",
        "free",
        "gratis",
        "premio",
        "bonus",
        "win",
        "gift",
        "password",
        "conta",
        "urgente",
        "pix",
        "bloqueio",
        "fatura",
        "suporte",
        "atendimento",
        "cadastre",
        "recuperar",
        "validar",
        "cancelamento",
        "cpf",
        "senha",
        "cartao",
        "pagamento",
        "boleto",
        "resgate",
        "beneficio",
        "bloqueado",
        "suspenso",
        "expirado",
        "regularizar",
        "confirmar",
        "verificacao",
        "autenticacao",
        "reembolso",
        "indenizacao",
        "pendencia",
        "multa",
        "tributo",
        "receita",
        "rastreamento",
        "entrega",
        "encomenda",
    ]
    encontradas = [p for p in palavras_chave if p in url_lower]
    if encontradas:
        motivos.append(
            f"Presença de termos sensíveis de engenharia social: {', '.join(encontradas)}."
        )

    extensoes = [".xyz", ".ru", ".tk", ".ml", ".ga"]
    ext_encontradas = [ext for ext in extensoes if ext in url_lower]
    if ext_encontradas:
        motivos.append(
            f"Uso de extensão de domínio com histórico elevado de fraudes ({', '.join(ext_encontradas)})."
        )

    if len(url_lower) > 80:
        motivos.append("URL com comprimento excessivo (mais de 80 caracteres).")
    if url_lower.count("-") > 3:
        motivos.append(
            "Uso excessivo de hífens no endereço (técnica de ofuscação)."
        )

    if url_lower.startswith("http://"):
        motivos.append("Conexão não criptografada (protocolo HTTP simples).")

    if not motivos:
        motivos.append(
            "Nenhum padrão crítico de risco foi identificado na estrutura da URL."
        )

    return motivos


def analisar_url(url):
    """Função orquestradora: executa a análise completa da URL."""

    if not url_valida(url):
        return {
            "status": "URL inválida",
            "is_phishing": False,
            "confianca": 0,
            "motivos": [
                "O endereço informado não é uma URL válida. Digite um endereço como https://www.google.com."
            ],
        }

    dados = [extrair_caracteristicas(url)]

    # Predição do modelo de Machine Learning
    resultado = modelo.predict(dados)
    probabilidade = modelo.predict_proba(dados)
    confianca = max(probabilidade[0]) * 100

    # Consulta ao VirusTotal e Motivos
    num_alertas_vt, resultado_api = verificar_virustotal(url)

    # Identifica quando a consulta ao VirusTotal falhou
    vt_indisponivel = num_alertas_vt is None

    print("RESULTADO VIRUSTOTAL:", resultado_api)
    print("ALERTAS VIRUSTOTAL:", num_alertas_vt)

    # Evita erros nos cálculos que utilizam os alertas
    if vt_indisponivel:
        num_alertas_vt = 0

    motivos = gerar_motivos(url, num_alertas_vt)

    if resultado[0] == 1:
        motivos = [
            m for m in motivos
            if "Nenhum padrão crítico" not in m
        ]
        motivos.append(
            "O modelo de Machine Learning identificou características "
            "que podem indicar uma tentativa de phishing."
        )

    is_http = url.lower().startswith("http://")
    alertas_heuristicos = len(
    [
        m for m in motivos
        if "Nenhum padrão crítico" not in m
        and "VirusTotal" not in m
    ]
    )
  
    # REGRA DE DECISÃO:
    # Combina Machine Learning, VirusTotal e indicadores de risco
    is_phishing = (
        (resultado[0] == 1)
        or (num_alertas_vt >= 2)
        or (alertas_heuristicos >= 2)
    )

    # Define o resultado final da análise
    if is_phishing:
        if resultado[0] == 1:
            status_texto = f"Possível phishing ({confianca:.2f}%)"
        else:
            status_texto = "Possível phishing (alerta de segurança)"

    elif vt_indisponivel:
        status_texto = "Análise parcial — VirusTotal indisponível"
        motivos.append(
            "O modelo de Machine Learning não identificou sinais "
            "suficientes de phishing. A verificação pelo VirusTotal "
            "não foi concluída."
        )

    else:
        status_texto = f"URL segura ({confianca:.2f}%)"

    return {
        "status": status_texto,
        "is_phishing": bool(is_phishing),
        "confianca": round(confianca, 2),
        "motivos": motivos,
    }