import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import joblib
import re

dados = {
    "url": [
        # ✅ seguras
        "https://google.com", "https://facebook.com", "https://amazon.com", "https://youtube.com",
        "https://microsoft.com", "https://gov.br", "https://uol.com.br", "https://globo.com",
        "https://github.com", "https://stackoverflow.com",
        "https://linkedin.com", "https://netflix.com",
        "https://apple.com", "https://bing.com","https://accounts.google.com/",
        "https://login.microsoftonline.com/",
        "https://login.live.com/",
        "https://account.microsoft.com/",
        "https://www.paypal.com/signin",
        "https://github.com/login",
        "https://www.linkedin.com/login",
        "https://www.amazon.com.br/ap/signin",
        "https://support.google.com/",
        "https://support.microsoft.com/",
        "https://myaccount.google.com/",
        "https://support.apple.com/",
        "https://support.spotify.com/",
        "https://help.netflix.com/",
        "https://www.paypal.com/br/home",
        "https://www.microsoft.com/security",
        "https://docs.github.com/",
        "https://support.mozilla.org/",
        "https://www.google.com/account/about/",
        "https://www.amazon.com.br/",
        # Novas URLs legítimas
        "https://www.python.org/",
        "https://docs.python.org/3/",
        "https://pypi.org/",
        "https://developer.mozilla.org/",
        "https://www.mozilla.org/",
        "https://www.cloudflare.com/",
        "https://www.adobe.com/",
        "https://account.adobe.com/",
        "https://www.dropbox.com/",
        "https://help.dropbox.com/",
        "https://www.spotify.com/",
        "https://support.zoom.com/",
        "https://www.apple.com/",
        "https://www.reddit.com/",
        "https://www.openstreetmap.org/",
        "https://www.wikimedia.org/",

        # ❌ phishing
        "http://login-google-seguro.com",
        "http://facebook-verifique-agora.net",
        "http://amazon-premio-gratis.biz",
        "http://youtube-free-gift.net",
        "http://banco-login123-seguro.com",
        "http://free-premio-login.com",
        "http://ganhe-dinheiro-agora.tk",
        "http://secure-bank-login.xyz",
        "http://update-conta-banco.com",
        "http://verifique-sua-conta.net",
        "http://abcxyzqweasd.com",
        "http://testeloginseguro.com",
        "http://verificacao-conta-urgente.com",
        "http://seguro-login-banco123.com",
        "http://acesso-restrito-conta.net",
        "http://usuario-verificar-dados.com",
        "http://conta-bloqueada-login.com",
        "http://seguranca-banco-online.xyz",
        "http://confirmacao-dados-banco.com",
        "http://atualizar-conta-imediato.net",

        # Novos exemplos simulados de phishing
        "https://login-banco-verificacao.example",
        "https://atualizar-dados-conta.example",
        "http://validar-cadastro-urgente.example",
        "https://confirmar-identidade-banco.example",
        "http://premio-resgate-imediato.example",
        # Novos exemplos fictícios de phishing
       "https://login-banco-urgente.example", 
       "https://verificar-senha-conta.example",
       "http://premio-gratis-resgate.example",
       "https://secure-bank-update.example",
       "http://cpf-pagamento-pendente.example",
       "https://confirmar-identidade.example",
       "http://conta-bloqueada-banco.example",
       "https://verificacao-login-google.example",
       "http://suporte-bancario-urgente.example",
       "https://atualizar-cadastro-seguro.example",
       "http://pagamento-boleto-vencido.example",
       "https://login-recuperar-acesso.example",
       "http://resgate-premio-imediato.example",
       "https://verificar-dados-bancarios.example",
       "http://senha-expirada-conta.example",
       "https://central-confirmacao-pix.example",
       "http://regularizar-cpf-bloqueado.example",
       "https://autenticacao-conta-urgente.example",
       "http://acesso-restrito-pagamento.example",
       "https://login-seguro-atualizacao.example",
       "http://confirmar-cartao-banco.example",
       "https://recuperar-conta-suspensa.example",
       "http://verificacao-usuario-premio.example",
       "https://suporte-login-bancario.example",
       "http://atualizar-senha-agora.example",
    ],
    "classe": [0]*50 + [1]*50
}

df = pd.DataFrame(dados)

def extrair_caracteristicas(url):
    url = url.lower()
    dominio = url.split("/")[2] if "://" in url else url

    return [
        len(url),
        url.count("."),
        url.count("-"),
        url.count("/"),
        url.count("@"),
        url.count("?"),
        url.count("="),

        sum(c.isdigit() for c in url),

        1 if url.startswith("https") else 0,
        1 if url.startswith("http") else 0,

        # IP ao invés de domínio
        1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0,

        len(dominio),
        dominio.count("."),
        sum(c.isdigit() for c in dominio),

        # TLD suspeitos
        int(".ru" in url),
        int(".tk" in url),
        int(".ml" in url),
        int(".ga" in url),
        int(".xyz" in url),

        # palavras suspeitas
        int("login" in url),
        int("secure" in url or "seguro" in url),
        int("verify" in url or "verifique" in url),
        int("bank" in url or "banco" in url),
        int("update" in url or "atualizacao" in url),
        int("free" in url or "gratis" in url),
        int("premio" in url),
        int("bonus" in url),
        int("win" in url),
        int("gift" in url),
        int("password" in url),
        int("conta" in url),
        int("urgente" in url),

        # padrões suspeitos
        1 if len(url) > 80 else 0,
        1 if url.count("-") > 3 else 0,
        1 if sum(c.isdigit() for c in url) > 5 else 0,
        1 if dominio.count(".") > 2 else 0,

        # 🔥 domínio estranho
        1 if dominio.count(".") == 1 and len(dominio.split(".")[0]) > 10 else 0,
    ]

if __name__ == "__main__":
    print("Treinando modelo...")

    X = df["url"].apply(extrair_caracteristicas).tolist()
    y = df["classe"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    modelo = RandomForestClassifier(
        n_estimators=300,
        max_depth=10,
        random_state=42
    )

    modelo.fit(X_train, y_train)

    # Avaliação do modelo
    previsoes = modelo.predict(X_test)
    acuracia = accuracy_score(y_test, previsoes)

    print(f"Acurácia do modelo: {acuracia * 100:.2f}%")

    print("\nResultados dos testes:")


    for url, esperado, previsto in zip(
        df.iloc[y_test.index]["url"], y_test, previsoes
    ):
        print(f"URL: {url}")
        print(f"Esperado: {'Segura' if esperado == 0 else 'Phishing'}")
        print(f"Previsto: {'Segura' if previsto == 0 else 'Phishing'}")
        print("--------------------")

    joblib.dump(modelo, "model/phishing_model.pkl")


    print("Modelo treinado e salvo com sucesso!")