
from flask import Flask, render_template, request, redirect, session, url_for
from authlib.integrations.flask_client import OAuth
from model.detector import analisar_url
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import sqlite3
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# Chave de sessão: configure SECRET_KEY no ambiente em produção.
app.secret_key = os.environ.get("SECRET_KEY", "chave-local-desenvolvimento")

oauth = OAuth(app)

google = oauth.register(
    name="google",
    client_id=os.environ.get("GOOGLE_CLIENT_ID"),
    client_secret=os.environ.get("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"}
)

DB_PATH = os.path.join(app.root_path, "usuarios.db")


# ==================================================
# CONEXÃO COM BANCO DE DADOS
# ==================================================

def conectar_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def criar_db():
    conn = conectar_db()
    c = conn.cursor()

    # Tabela de usuários
    c.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT UNIQUE,
            senha TEXT,
            email TEXT,
            data_cadastro DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Atualização de bancos antigos
    c.execute("PRAGMA table_info(usuarios)")
    colunas = [coluna["name"] for coluna in c.fetchall()]

    if "email" not in colunas:
        c.execute("ALTER TABLE usuarios ADD COLUMN email TEXT")

    if "google_id" not in colunas:
        c.execute("ALTER TABLE usuarios ADD COLUMN google_id TEXT")

    c.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_usuarios_google_id
        ON usuarios(google_id)
    """)

    if "data_cadastro" not in colunas:
        c.execute(
            "ALTER TABLE usuarios ADD COLUMN data_cadastro DATETIME"
        )

    # Tabela de histórico
    c.execute("""
        CREATE TABLE IF NOT EXISTS historico (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT,
            url TEXT,
            resultado TEXT,
            data_hora DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Tabela de relatos de erros nas análises
    c.execute("""
        CREATE TABLE IF NOT EXISTS relatos_erros (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT,
            url TEXT NOT NULL,
            tipo_erro TEXT NOT NULL,
            classificacao TEXT NOT NULL,
            data_hora DATETIME DEFAULT CURRENT_TIMESTAMP,
            status TEXT DEFAULT 'Pendente'
        )
    """)

    conn.commit()
    conn.close()

criar_db()


# ==================================================
# FUNÇÕES DE SEGURANÇA
# ==================================================

def senha_valida(senha_digitada, senha_salva):
    if not senha_digitada or not senha_salva:
        return False

    # Compatibilidade com senhas antigas em texto puro.
    # Somente hashes gerados pelo sistema são reconhecidos.
    if senha_salva.startswith(("scrypt:", "pbkdf2:")):
        try:
            return check_password_hash(senha_salva, senha_digitada)
        except ValueError:
            return False

    return senha_digitada == senha_salva


def usuario_atual():
    usuario = session.get("usuario")

    if not usuario:
        return None

    conn = conectar_db()
    user = conn.execute(
        "SELECT * FROM usuarios WHERE usuario=?",
        (usuario,)
    ).fetchone()
    conn.close()

    return user


# ==================================================
# PÁGINA INICIAL E ANÁLISE DE URL
# ==================================================

@app.route("/", methods=["GET", "POST"])
def home():
    resultado = None
    mensagem = request.args.get("msg")
    usuario_logado = session.get("usuario")

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if url:
            resultado = analisar_url(url)

            if usuario_logado and resultado and resultado["status"] != "URL inválida":
                conn = conectar_db()

                conn.execute(
                    """
                    INSERT INTO historico (usuario, url, resultado)
                    VALUES (?, ?, ?)
                    """,
                    (usuario_logado, url, str(resultado))
                )

                conn.commit()
                conn.close()

    return render_template(
        "index.html",
        resultado=resultado,
        usuario=usuario_logado,
        mensagem=mensagem
    )

# ==================================================
# HISTÓRICO DO USUÁRIO
# ==================================================

@app.route("/historico")
def historico():
    usuario_logado = session.get("usuario")

    if not usuario_logado:
        return redirect("/?msg=usuario_nao_existe")

    conn = conectar_db()

    registros = conn.execute(
        """
        SELECT id, url, resultado, data_hora
        FROM historico
        WHERE usuario=?
        ORDER BY id DESC
        """,
        (usuario_logado,)
    ).fetchall()

    conn.close()

    # Mantém a estrutura de tuplas usada no HTML antigo.
    registros = [tuple(registro) for registro in registros]

    return render_template(
        "historico.html",
        historico=registros,
        usuario=usuario_logado
    )


# ==================================================
# EXCLUIR ITEM DO HISTÓRICO
# ==================================================

@app.route("/excluir_historico/<int:item_id>", methods=["POST"])
def excluir_historico(item_id):
    usuario_logado = session.get("usuario")

    if not usuario_logado:
        return redirect("/?msg=usuario_nao_existe")

    conn = conectar_db()

    conn.execute(
        """
        DELETE FROM historico
        WHERE id=? AND usuario=?
        """,
        (item_id, usuario_logado)
    )

    conn.commit()
    conn.close()

    return redirect("/historico")


# ==================================================
# LIMPAR TODO O HISTÓRICO
# ==================================================

@app.route("/limpar_historico", methods=["POST"])
def limpar_historico():
    usuario_logado = session.get("usuario")

    if not usuario_logado:
        return redirect("/?msg=usuario_nao_existe")

    conn = conectar_db()

    conn.execute(
        "DELETE FROM historico WHERE usuario=?",
        (usuario_logado,)
    )

    conn.commit()
    conn.close()

    return redirect("/historico")


# ==================================================
# PAINEL ADMINISTRATIVO
# ==================================================

@app.route("/admin")
def admin():
    usuario_logado = session.get("usuario")

    if not usuario_logado or usuario_logado.lower() != "admin":
        return redirect("/?msg=acesso_negado")

    conn = conectar_db()
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM usuarios")
    total_usuarios = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM historico")
    total_analises = c.fetchone()[0]

    c.execute("""
        SELECT COUNT(*) FROM historico
        WHERE resultado LIKE '%Phishing%'
           OR resultado LIKE '%Suspeito%'
           OR resultado LIKE '%Perigo%'
           OR resultado LIKE '%Malicioso%'
    """)
    total_perigosos = c.fetchone()[0]

    c.execute(
        "SELECT id, usuario FROM usuarios ORDER BY id DESC"
    )
    lista_usuarios = [
        tuple(item) for item in c.fetchall()
    ]

    c.execute("""
        SELECT usuario, url, resultado, data_hora
        FROM historico
        ORDER BY id DESC
        LIMIT 30
    """)
    log_global = [
        tuple(item) for item in c.fetchall()
    ]

    # Buscar relatos enviados pelo chatbot
    c.execute("""
        SELECT id, usuario, url, tipo_erro, classificacao, data_hora, status
        FROM relatos_erros
        ORDER BY id DESC
    """)

    lista_relatos = c.fetchall()

    conn.close()

    return render_template(
        "admin.html",
        usuario=usuario_logado,
        total_usuarios=total_usuarios,
        total_analises=total_analises,
        total_perigosos=total_perigosos,
        usuarios=lista_usuarios,
        log=log_global,
        relatos=lista_relatos
    )

# ==================================================
# LOGIN COM GOOGLE
# ==================================================

@app.route("/login/google")
def login_google():
    redirect_uri = url_for("google_callback", _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route("/auth/google/callback")
def google_callback():
    try:
        token = google.authorize_access_token()
        dados_google = token.get("userinfo")

        if not dados_google:
            return redirect("/?msg=google_erro")

        if dados_google.get("email_verified") is not True:
            return redirect("/?msg=google_erro")

        google_id = dados_google.get("sub")
        email = dados_google.get("email")

        if not google_id or not email:
            return redirect("/?msg=google_erro")

        conn = conectar_db()

        try:
            # Verifica se a conta Google já está cadastrada
            user = conn.execute(
                "SELECT * FROM usuarios WHERE google_id=?",
                (google_id,)
            ).fetchone()

            if not user:
                # Obtém o nome da pessoa pelo Google
                nome_google = dados_google.get("name", "").strip()

                # Usa o nome do Google ou um nome alternativo
                if nome_google:
                    usuario_base = nome_google[:50]
                else:
                    usuario_base = "google_" + google_id[:12]

                usuario = usuario_base

                # Impede nomes de usuário duplicados
                contador = 1
                while conn.execute(
                    "SELECT id FROM usuarios WHERE usuario=?",
                    (usuario,)
                ).fetchone():
                    sufixo = f"_{contador}"
                    usuario = usuario_base[:50 - len(sufixo)] + sufixo
                    contador += 1

                # Cadastra o usuário sem senha local
                conn.execute(
                    """
                    INSERT INTO usuarios (usuario, senha, email, google_id)
                    VALUES (?, ?, ?, ?)
                    """,
                    (usuario, None, email, google_id)
                )

                conn.commit()
                
            else:
                usuario = user["usuario"]

        finally:
            conn.close()

        # Inicia a sessão do usuário
        session.clear()
        session["usuario"] = usuario

        return redirect("/?msg=login_ok")

    except Exception:
        app.logger.exception("Erro na autenticação com Google")
        return redirect("/?msg=google_erro")
        
# ==================================================
# LOGIN
# ==================================================

@app.route("/login", methods=["POST"])
def login():
    usuario = request.form.get("usuario", "").strip()
    senha = request.form.get("senha", "")

    conn = conectar_db()

    user = conn.execute(
        "SELECT * FROM usuarios WHERE usuario=?",
        (usuario,)
    ).fetchone()

    if not user:
        conn.close()
        return redirect("/?msg=usuario_nao_existe")

    if not senha_valida(senha, user["senha"]):
        conn.close()
        return redirect("/?msg=senha_errada")

    # Migração automática de senha antiga para hash
    if not user["senha"].startswith(("scrypt:", "pbkdf2:")):
        conn.execute(
            "UPDATE usuarios SET senha=? WHERE id=?",
            (generate_password_hash(senha), user["id"])
        )
        conn.commit()

    conn.close()

    session.clear()
    session["usuario"] = user["usuario"]

    return redirect("/?msg=login_ok")


# ==================================================
# CADASTRO
# ==================================================

@app.route("/cadastro", methods=["POST"])
def cadastro():
    usuario = request.form.get("usuario", "").strip()
    senha = request.form.get("senha", "")

    if not usuario or len(senha) < 8:
        return redirect("/?msg=dados_invalidos")

    senha_protegida = generate_password_hash(senha)

    conn = conectar_db()

    try:
        conn.execute(
            """
            INSERT INTO usuarios
            (usuario, senha, data_cadastro)
            VALUES (?, ?, ?)
            """,
            (
                usuario,
                senha_protegida,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )
        )

        conn.commit()

    except sqlite3.IntegrityError:
        return redirect("/?msg=usuario_existente")

    finally:
        conn.close()

    return redirect("/?msg=cadastro_ok")


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# ==================================================
# PERFIL DO USUÁRIO
# ==================================================

@app.route("/perfil")
def perfil():
    user = usuario_atual()

    if not user:
        session.clear()
        return redirect("/?msg=usuario_nao_existe")

    conn = conectar_db()

    total_analises = conn.execute(
        """
        SELECT COUNT(*)
        FROM historico
        WHERE usuario=?
        """,
        (user["usuario"],)
    ).fetchone()[0]

    conn.close()

    return render_template(
        "perfil.html",
        usuario=user["usuario"],
        dados_usuario=(user["id"], user["usuario"]),
        email=user["email"],
        data_cadastro=user["data_cadastro"],
        total_analises=total_analises,
        conta_google=bool(user["google_id"] and not user["senha"]),
        mensagem=request.args.get("msg")
    )

# ==================================================
# EDITAR INFORMAÇÕES DO PERFIL
# ==================================================

@app.route("/editar_perfil", methods=["POST"])
def editar_perfil():
    user = usuario_atual()

    if not user:
        session.clear()
        return redirect("/?msg=usuario_nao_existe")

    novo_usuario = request.form.get("novo_usuario", "").strip()
    novo_email = request.form.get("novo_email", "").strip()

    # Validação dos dados
    if (
        len(novo_usuario) < 3
        or len(novo_usuario) > 50
        or len(novo_email) > 254
        or (novo_email and (
            "@" not in novo_email
            or "." not in novo_email.split("@")[-1]
        ))
    ):
        return redirect("/perfil?msg=dados_invalidos")

    # Protege o nome reservado para administração
    if (
        novo_usuario.lower() == "admin"
        and user["usuario"].lower() != "admin"
    ):
        return redirect("/perfil?msg=usuario_existente")

    conn = conectar_db()

    try:
        # Verifica se outro usuário já possui esse nome
        existente = conn.execute(
            """
            SELECT id FROM usuarios
            WHERE usuario = ? COLLATE NOCASE
            AND id != ?
            """,
            (novo_usuario, user["id"])
        ).fetchone()

        if existente:
            return redirect("/perfil?msg=usuario_existente")

        # Atualiza o cadastro
        conn.execute(
            """
            UPDATE usuarios
            SET usuario = ?, email = ?
            WHERE id = ?
            """,
            (novo_usuario, novo_email or None, user["id"])
        )

        # Preserva as análises feitas com o nome antigo
        if novo_usuario != user["usuario"]:
            conn.execute(
                """
                UPDATE historico
                SET usuario = ?
                WHERE usuario = ?
                """,
                (novo_usuario, user["usuario"])
            )

        conn.commit()

    except sqlite3.IntegrityError:
        conn.rollback()
        return redirect("/perfil?msg=usuario_existente")

    finally:
        conn.close()

    # Atualiza a sessão com o novo nome
    session["usuario"] = novo_usuario

    return redirect("/perfil?msg=perfil_atualizado")


# ==================================================
# ALTERAR SENHA
# ==================================================

@app.route("/alterar_senha", methods=["POST"])
def alterar_senha():
    user = usuario_atual()

    if not user:
        return redirect("/?msg=usuario_nao_existe")

    # Contas Google sem senha local
    if user["google_id"] and not user["senha"]:
        return redirect("/perfil?msg=conta_google")

    senha_atual = request.form.get("senha_atual", "")
    nova_senha = request.form.get("nova_senha", "")
    confirmar_senha = request.form.get("confirmar_senha", "")

    # Verifica senha atual
    if not senha_valida(senha_atual, user["senha"]):
        return redirect("/perfil?msg=senha_atual_incorreta")

    # Verifica tamanho mínimo
    if len(nova_senha) < 8:
        return redirect("/perfil?msg=senha_curta")

    # Verifica confirmação
    if nova_senha != confirmar_senha:
        return redirect("/perfil?msg=senhas_diferentes")

    # Impede reutilização da senha atual
    if senha_valida(nova_senha, user["senha"]):
        return redirect("/perfil?msg=senha_igual")

    nova_senha_hash = generate_password_hash(nova_senha)

    conn = conectar_db()

    conn.execute(
        "UPDATE usuarios SET senha=? WHERE id=?",
        (nova_senha_hash, user["id"])
    )

    conn.commit()
    conn.close()

    # Encerra a sessão após a troca de senha.
    session.clear()

    return redirect("/?msg=senha_alterada")


# ==================================================
# REGISTRAR RELATOS DE ERROS
# ==================================================

@app.route("/registrar_relato", methods=["POST"])
def registrar_relato():
    dados = request.get_json(silent=True)

    if not isinstance(dados, dict):
        return {"erro": "Dados inválidos."}, 400

    url = str(dados.get("url", "")).strip()
    tipo_erro = str(dados.get("tipo_erro", "")).strip()
    classificacao = str(dados.get("classificacao", "")).strip()

    if (
        not url.startswith(("https://", "http://"))
        or len(url) > 2048
        or tipo_erro not in ("falso_positivo", "falso_negativo")
        or classificacao not in ("seguro", "perigoso")
    ):
        return {"erro": "Informações do relato inválidas."}, 400

    if (
        (tipo_erro == "falso_positivo" and classificacao != "perigoso")
        or (tipo_erro == "falso_negativo" and classificacao != "seguro")
    ):
        return {"erro": "Classificação incompatível com o relato."}, 400

    usuario = session.get("usuario")

    try:
        conn = conectar_db()

        try:
            cursor = conn.execute(
                """
                INSERT INTO relatos_erros
                (usuario, url, tipo_erro, classificacao)
                VALUES (?, ?, ?, ?)
                """,
                (usuario, url, tipo_erro, classificacao)
            )

            conn.commit()
            relato_id = cursor.lastrowid

        finally:
            conn.close()

    except sqlite3.Error:
        app.logger.exception("Erro ao registrar relato")
        return {"erro": "Não foi possível salvar o relato."}, 500

    return {
        "sucesso": True,
        "mensagem": "Relato registrado com sucesso.",
        "protocolo": relato_id
    }, 201

# ==================================================
# INICIAR SISTEMA
# ==================================================

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)