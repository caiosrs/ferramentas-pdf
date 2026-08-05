from flask import Flask, render_template, request, session, send_file
from flask import redirect, url_for, flash
from functools import wraps
from dotenv import load_dotenv
import pandas as pd
import pikepdf, zipfile, io, openpyxl, pdfplumber, re, os, smtplib, secrets, unicodedata, time
from datetime import datetime, timedelta
from PyPDF2 import PdfReader, PdfWriter
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.application import MIMEApplication
from docx import Document
from openai import OpenAI
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Frame, KeepInFrame
from flask import abort
import concurrent.futures
import pyodbc
from google.oauth2 import service_account
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload

# ─────────────────────────────────────────────
# CARREGAR VARIÁVEIS DE AMBIENTE
# ─────────────────────────────────────────────
load_dotenv()
# ─────────────────────────────────────────────
# APP
# ─────────────────────────────────────────────

app = Flask(__name__)
app.secret_key                           = os.getenv("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=20)

# ─────────────────────────────────────────────
# BANCO DE DADOS
# ─────────────────────────────────────────────

def conectar_banco():
    conn_str = (
        f"DRIVER={{SQL Server}};"
        f"SERVER={os.getenv('DB_SERVER')};"
        f"DATABASE={os.getenv('DB_NAME')};"
        f"UID={os.getenv('DB_USER')};"
        f"PWD={os.getenv('DB_PWD')};"
    )
    return pyodbc.connect(conn_str)

# ─────────────────────────────────────────────
# GOOGLE DRIVE
# ─────────────────────────────────────────────

GDRIVE_SCOPES           = ["https://www.googleapis.com/auth/drive.readonly"]
GDRIVE_CREDENTIALS_FILE = os.getenv("GDRIVE_CREDENTIALS_FILE","credenciais_google_drive.json")

def obter_servico_drive():
    """Cria (a cada chamada) o client autenticado da API do Google Drive."""
    credenciais = service_account.Credentials.from_service_account_file(
        GDRIVE_CREDENTIALS_FILE, scopes=GDRIVE_SCOPES
    )
    return build("drive", "v3", credentials=credenciais, cache_discovery=False)

def baixar_arquivo_drive(file_id: str) -> io.BytesIO:
    servico  = obter_servico_drive()
    pedido   = servico.files().get_media(fileId=file_id)
    buffer   = io.BytesIO()
    baixador = MediaIoBaseDownload(buffer, pedido)
    concluido = False
    while not concluido:
        _, concluido = baixador.next_chunk()
    buffer.seek(0)
    return buffer

# ─────────────────────────────────────────────
# AUTENTICAÇÃO POR TOKEN (CPF + DATA ÚLTIMO ACESSO)
# ─────────────────────────────────────────────

FERRAMENTA_SLUGS = {
    "envio_emails_criptografados": 1,
    "proteger_multiplos_pdfs":     2,
    "proteger_unico_pdf":          3,
    "separar_pdf":                 4,
    "agente_ia":                   5,
    "pesquisar_comprovantes":      6,
}

PAGINA_ENDPOINT = {
    1: "envio_emails_criptografados",
    2: "proteger_multiplos_pdfs",
    3: "proteger_unico_pdf",
    4: "separar_pdf",
    5: "agente_ia",
    6: "pesquisar_comprovantes",
}

def decodificar_token(k: str):
    """
    k = CPF (11 dígitos) + AAAAMMDDHHMMSS (14 dígitos) = 25 dígitos total
    Retorna (cpf_str, datetime) ou (None, None) se inválido.
    DTULTACESSO no banco tem milissegundos — o token usa só segundos.
    """
    if not k or not k.isdigit() or len(k) != 25:
        return None, None
    cpf   = k[:11]
    parte = k[11:]
    try:
        dt = datetime.strptime(parte, "%Y%m%d%H%M%S")
    except ValueError:
        return None, None
    return cpf, dt

def verificar_acesso(cpf: str, dt_acesso: datetime, cod_ferramenta: int) -> bool:
    """
    1. Confirma CPF + DTULTACESSO (truncado em segundos) em tbuser001
    2. Confirma que a ferramenta está liberada para esse usuário em TBPAGINAEXT002
    """
    try:
        conn   = conectar_banco()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT CODUSUARIO
            FROM   tbuser001
            WHERE  CPF = ?
              AND  CONVERT(VARCHAR, DTULTACESSO, 20) = ?
        """, cpf, dt_acesso.strftime("%Y-%m-%d %H:%M:%S"))

        row = cursor.fetchone()
        if not row:
            conn.close()
            return False

        codusuario = row[0]

        cursor.execute("""
            SELECT 1
            FROM   TBPAGINAEXT002
            WHERE  CODUSUARIO = ?
              AND  CODPAGINA  = ?
        """, codusuario, cod_ferramenta)

        liberado = cursor.fetchone() is not None
        conn.close()
        return liberado

    except Exception as e:
        print(f"Erro ao verificar acesso: {e}")
        return False

def gerar_link(cpf: str, dt_ultimo_acesso: datetime, nome_rota: str, host="10.1.2.86:5000") -> str:
    """
    Gera o link de acesso para enviar ao funcionário.
    nome_rota deve ser uma chave de FERRAMENTA_SLUGS, ex: "separar_pdf"
    """
    token = cpf + dt_ultimo_acesso.strftime("%Y%m%d%H%M%S")
    return f"http://{host}/{nome_rota}?k={token}"

def sessao_autenticada_viva() -> bool:
    ultima_ativ = session.get("ultima_atividade")
    if not ultima_ativ or not session.get("cpf_autenticado"):
        return False
    try:
        ultima_ativ_dt = datetime.fromisoformat(ultima_ativ)
    except ValueError:
        return False
    return (datetime.utcnow() - ultima_ativ_dt) < timedelta(minutes=20)


def requer_acesso(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ferramenta_cod = FERRAMENTA_SLUGS.get(f.__name__)
        if ferramenta_cod is None:
            abort(403)

        agora       = datetime.utcnow()
        ultima_ativ = session.get("ultima_atividade")
        sessao_viva = False

        if ultima_ativ:
            try:
                ultima_ativ_dt = datetime.fromisoformat(ultima_ativ)
                sessao_viva    = (agora - ultima_ativ_dt) < timedelta(minutes=20)
            except ValueError:
                session.clear()

        ferramentas_liberadas = session.get("ferramentas_liberadas", [])
        sessao_ok = (
            sessao_viva
            and "k" not in request.args
            and session.get("cpf_autenticado")
            and (
                f.__name__ in ferramentas_liberadas
                or session.get("ferramenta_autenticada") == ferramenta_cod
            )
        )

        if sessao_ok:
            session["ultima_atividade"] = agora.isoformat()
            session.permanent           = True
            return f(*args, **kwargs)

        k = request.args.get("k", "").strip()
        cpf, dt = decodificar_token(k)
        if not cpf or not dt or not verificar_acesso(cpf, dt, ferramenta_cod):
            abort(403)

        session["cpf_autenticado"]        = cpf
        session["k_token"]                = k
        session["ferramenta_autenticada"] = ferramenta_cod
        if f.__name__ not in ferramentas_liberadas:
            ferramentas_liberadas.append(f.__name__)
            session["ferramentas_liberadas"] = ferramentas_liberadas

        session["ultima_atividade"] = datetime.utcnow().isoformat()
        session.permanent           = True

        if request.method == "GET" and "k" in request.args:
            return redirect(url_for(request.endpoint, **(request.view_args or {})))

        return f(*args, **kwargs)
    return decorated

# ─────────────────────────────────────────────
# FUNÇÕES AUXILIARES
# ─────────────────────────────────────────────

def remover_acentos(texto):
    if not texto:
        return ""
    return "".join(c for c in unicodedata.normalize('NFD', texto) if unicodedata.category(c) != 'Mn')

def validar_email(email):
    return bool(re.match(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$", (email or "").strip()))

def validar_matricula(m):
    return bool(m and str(m).isdigit())

def limpar_cpf(cpf):
    if not cpf:
        return ""
    numeros = ''.join(filter(str.isdigit, str(cpf)))
    return numeros[:6] if len(numeros) >= 6 else ""

def ler_arquivo_senhas(uploaded_file):
    filename = uploaded_file.filename.lower()
    content  = uploaded_file.read()
    linhas   = []
    try:
        if filename.endswith(".xlsx"):
            wb = openpyxl.load_workbook(io.BytesIO(content))
            ws = wb.active
            for row in ws.iter_rows(values_only=True):
                if row and len(row) >= 2:
                    linhas.append((str(row[0]).strip(), str(row[1]).strip()))
        else:
            return None, "Formato inválido. Envie apenas arquivos .xlsx."
        return linhas, None
    except Exception as e:
        return None, str(e)

def enviar_email(dest, bcc, assunto, msg_txt, anexo_bytes, anexo_nome):
    try:
        msg            = MIMEMultipart()
        msg['From']    = os.getenv("SMTP_EMAIL")
        msg['To']      = dest
        msg['Subject'] = assunto

        mime_text = MIMEText(msg_txt, 'plain', 'utf-8')
        mime_text.add_header('Content-Language', 'pt-BR')
        msg.attach(mime_text)

        if anexo_bytes:
            part = MIMEApplication(anexo_bytes, Name=anexo_nome)
            part['Content-Disposition'] = f'attachment; filename="{anexo_nome}"'
            msg.attach(part)

        with smtplib.SMTP('email-smtp.us-east-1.amazonaws.com', 587) as server:
            server.starttls()
            server.login(os.getenv("SMTP_USER"), os.getenv("SMTP_PWD"))

            destinatarios = [dest]
            if bcc:
                bcc_emails = [e.strip() for e in re.split(r'[;,]', bcc) if e.strip()]
                destinatarios.extend(bcc_emails)

            email_historico_fixo = os.getenv("SMTP_HISTORICO", "")
            if email_historico_fixo and email_historico_fixo not in destinatarios:
                destinatarios.append(email_historico_fixo)

            server.sendmail(msg['From'], destinatarios, msg.as_string())
        return True
    except Exception as e:
        print(f"Erro ao enviar e-mail para {dest}: {e}")
        return False

def ler_arquivo_dados(uploaded_file):
    try:
        filename      = uploaded_file.filename.lower()
        content_bytes = uploaded_file.read()
        linhas        = []

        if filename.endswith(".csv") or filename.endswith(".txt"):
            text = content_bytes.decode("utf-8", errors="ignore")
            for linha_texto in text.splitlines():
                row = [campo.strip() for campo in linha_texto.strip().split(",")]
                if len(row) >= 5 and any(cell != "" for cell in row):
                    linhas.append(row)
        elif filename.endswith(".xlsx"):
            wb = openpyxl.load_workbook(io.BytesIO(content_bytes))
            ws = wb.active
            for row in ws.iter_rows(values_only=True):
                linha = [str(cell).strip() if cell is not None else "" for cell in row]
                if len(linha) >= 5 and any(cell != "" for cell in linha):
                    linhas.append(linha)
        else:
            return None, "Formato inválido. Envie CSV, TXT ou XLSX."

        return linhas, None
    except Exception as e:
        return None, f"Erro ao ler arquivo de dados: {e}"

def extrair_texto_apos_prefixo(texto, prefixo):
    index = texto.find(prefixo)
    if index == -1:
        return None
    inicio = index + len(prefixo)
    while inicio < len(texto) and texto[inicio] in (' ', '\n', '\t', '\r'):
        inicio += 1
    if inicio >= len(texto):
        return None
    fim = inicio
    while fim < len(texto) and texto[fim] not in (' ', '\n', '\t', '\r'):
        fim += 1
    return texto[inicio:fim].strip()

def processar_pdf_separar(nome_busca, prefixo_arquivo, pdf_file):
    try:
        pdf_reader    = PdfReader(io.BytesIO(pdf_file.read()))
        total_paginas = len(pdf_reader.pages)
        encontrado    = False

        for i in range(total_paginas):
            try:
                texto = pdf_reader.pages[i].extract_text()
            except:
                texto = ""

            if nome_busca.lower() in texto.lower() and not encontrado:
                writer = PdfWriter()
                for j in range(i, min(i + 3, total_paginas)):
                    writer.add_page(pdf_reader.pages[j])

                texto_completo = ''.join(
                    p.extract_text() for p in pdf_reader.pages[i:min(i+3, total_paginas)]
                )
                nome_arquivo_extraido = extrair_texto_apos_prefixo(texto_completo, prefixo_arquivo)

                if not nome_arquivo_extraido:
                    return None, None, f"Prefixo '{prefixo_arquivo}' não encontrado!"

                nome_base_sanitizado = "".join(
                    c for c in nome_arquivo_extraido if c.isalnum() or c in ('.', '-', '_')
                ) or "resultado_sem_nome"

                nome_arquivo_final = f"Separado_{nome_base_sanitizado}_{datetime.now().strftime('%d%m%Y_%H%M%S')}.pdf"

                output_pdf_buffer = io.BytesIO()
                writer.write(output_pdf_buffer)
                output_pdf_buffer.seek(0)

                encontrado = True
                return output_pdf_buffer.getvalue(), nome_arquivo_final, None

        return None, None, f"Nome '{nome_busca}' não encontrado em nenhuma página do PDF!"

    except Exception as e:
        return None, None, f"Ocorreu um erro no processamento do PDF: {str(e)}"

# ─────────────────────────────────────────────
# OPENAI
# ─────────────────────────────────────────────

resumo_global = ""

api_key = os.getenv("OPENAI_API_KEY")
if api_key:
    client = OpenAI(api_key=api_key)
else:
    client = None
    print("⚠️ OPENAI_API_KEY não encontrada. Rodando em modo desenvolvimento.")

def extract_text_from_pdf(file):
    text = ""
    with pdfplumber.open(file) as pdf:
        for page in pdf.pages:
            text += page.extract_text() or ""
            text += "\n"
    return text

def extract_text_from_docx(file):
    doc = Document(file)
    return "\n".join([p.text for p in doc.paragraphs])

def criptografar_pdf(pdf_bytes, senha):
    try:
        input_buffer  = io.BytesIO(pdf_bytes)
        output_buffer = io.BytesIO()
        with pikepdf.open(input_buffer) as pdf:
            pdf.save(output_buffer, encryption=pikepdf.Encryption(user=senha, owner=senha, R=4))
        return output_buffer.getvalue()
    except Exception as e:
        print("Erro ao criptografar:", e)
        return None

# ─────────────────────────────────────────────
# ROTAS
# ─────────────────────────────────────────────

@app.route("/")
def home():
    agora       = datetime.utcnow()
    ultima_ativ = session.get("ultima_atividade")
    sessao_viva = False

    if ultima_ativ:
        try:
            ultima_ativ_dt = datetime.fromisoformat(ultima_ativ)
            sessao_viva    = (agora - ultima_ativ_dt) < timedelta(minutes=20)
        except ValueError:
            session.clear()

    if "k" not in request.args and sessao_viva and session.get("cpf_autenticado"):
        # Sessão ainda válida — recarrega as ferramentas da sessão sem ir ao banco
        endpoints_liberados = session.get("ferramentas_liberadas", [])

        PAGINA_INFO_LABEL = {
            "envio_emails_criptografados": "envio_emails_criptografados",
            "proteger_multiplos_pdfs":     "proteger_multiplos_pdfs",
            "proteger_unico_pdf":          "proteger_unico_pdf",
            "separar_pdf":                 "separar_pdf",
            "agente_ia":                   "agente_ia",
            "pesquisar_comprovantes":      "pesquisar_comprovantes",
            
        }

        ferramentas = [
            {"endpoint": ep, "url": url_for(ep)}
            for ep in endpoints_liberados
            if ep in PAGINA_INFO_LABEL
        ]

        session["ultima_atividade"] = agora.isoformat()
        session.permanent = True

        return render_template("index.html", title="Início", ferramentas=ferramentas)

    k = request.args.get("k", "").strip()

    if not k:
        abort(403)

    if k:
        cpf, dt = decodificar_token(k)

        if not cpf or not dt:
            abort(403)

        try:
            conn = conectar_banco()
            cursor = conn.cursor()

            cursor.execute("""
                SELECT CODUSUARIO
                FROM tbuser001
                WHERE CPF = ?
                  AND CONVERT(VARCHAR, DTULTACESSO, 20) = ?
            """, cpf, dt.strftime("%Y-%m-%d %H:%M:%S"))

            row = cursor.fetchone()
            if not row:
                conn.close()
                abort(403)

            codusuario = row[0]

            cursor.execute("""
                SELECT p.CODPAGINA, p.NOME
                FROM TBPAGINAEXT001 p
                JOIN TBPAGINAEXT002 r ON r.CODPAGINA = p.CODPAGINA
                WHERE r.CODUSUARIO = ?
            """, codusuario)

            ferramentas_banco = cursor.fetchall()
            conn.close()

        except Exception as e:
            print(f"Erro ao carregar home: {e}")
            abort(403)

    PAGINA_INFO = {
        1: "envio_emails_criptografados",
        2: "proteger_multiplos_pdfs",
        3: "proteger_unico_pdf",
        4: "separar_pdf",
        5: "agente_ia",
        6: "pesquisar_comprovantes",
    }

    ferramentas         = []
    endpoints_liberados = []

    for cod, nome in ferramentas_banco:
        endpoint = PAGINA_INFO.get(cod)
        if endpoint:
            ferramentas.append({
                "endpoint": endpoint,
                "url":      url_for(endpoint),
            })
            endpoints_liberados.append(endpoint)

    session["cpf_autenticado"]       = cpf
    session["ferramentas_liberadas"] = endpoints_liberados
    session["ultima_atividade"]      = agora.isoformat()
    session.permanent                = True
    session.pop("k_token", None)
    session.pop("ferramenta_autenticada", None)

    return redirect(url_for("home"))

# ─── remover dps ───
@app.route("/debug_token")
def debug_token():
    if os.getenv("ENABLE_DEBUG_TOKEN") != "1":
        abort(403)

    k = request.args.get("k", "").strip()
    cpf, dt = decodificar_token(k)  

    if not cpf:
        return f"Token inválido. k='{k}' len={len(k)}"

    try:
        conn   = conectar_banco()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT CODUSUARIO, CPF,
                   CONVERT(VARCHAR, DTULTACESSO, 20) as dt_banco
            FROM tbuser001 WHERE CPF = ?
        """, cpf)
        row = cursor.fetchone()
        conn.close()

        if not row:
            return f"CPF {cpf} não encontrado no banco."

        dt_token = dt.strftime("%Y-%m-%d %H:%M:%S")
        batem    = row[2] == dt_token

        return (
            f"<b>CPF no token:</b> {cpf}<br>"
            f"<b>DT no token:</b>  {dt_token}<br>"
            f"<b>DT no banco:</b>  {row[2]}<br>"
            f"<b>Batem?</b>        {batem}<br><br>"
            f"<b>Link correto:</b> /?k={cpf}{row[2].replace('-','').replace(' ','').replace(':','')}"
        )
    except Exception as e:
        return f"Erro: {e}"

@app.route("/envio_emails_criptografados", methods=["GET", "POST"])
@requer_acesso
def envio_emails_criptografados():
    log = []

    def escrever_log(msg):
        log.append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")

    if request.method == "POST":
        nome            = (request.form.get("nome") or "").strip()
        assunto         = (request.form.get("assunto") or "").strip()
        cc              = (request.form.get("cc") or "").strip()
        mensagem        = (request.form.get("mensagem") or "").strip()
        anexo_nome_base = (request.form.get("anexo_nome") or "").strip()
        dados_file      = request.files.get("dados_file")
        pdf_files       = [f for f in request.files.getlist("pdf_files") if f.filename.lower().endswith(".pdf")]

        if not all([nome, assunto, mensagem, anexo_nome_base, dados_file]) or not pdf_files:
            escrever_log("ERRO: Preencha todos os campos e carregue os arquivos.")
            return render_template("envio_emails_criptografados.html", title="Criptografar PDF",
                error="Preencha todos os campos e carregue os arquivos.", log=log,
                nome=nome, assunto=assunto, cc=cc, mensagem=mensagem, anexo_nome=anexo_nome_base)

        linhas_dados, erro_dados = ler_arquivo_dados(dados_file)
        if erro_dados:
            escrever_log(f"ERRO: {erro_dados}")
            return render_template("envio_emails_criptografados.html", title="Envio Emails Criptografados",
                error="Erro ao ler arquivo de dados.", log=log,
                nome=nome, assunto=assunto, cc=cc, mensagem=mensagem, anexo_nome=anexo_nome_base)

        pdf_map = {}
        for f in pdf_files:
            try:
                nome_arquivo = os.path.basename(f.filename)
                if nome_arquivo.lower().endswith(".pdf"):
                    pdf_map[nome_arquivo] = f.read()
            except Exception as e:
                escrever_log(f"AVISO: falha ao ler {f.filename}: {e}")

        sucessos = erros = avisos = 0
        contador = 1
        total    = len(linhas_dados) if linhas_dados else 0
        escrever_log(f"=== INÍCIO DO PROCESSAMENTO ({total} registros) ===")

        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zipf:
            for idx, row in enumerate(linhas_dados, 1):
                if len(row) < 5:
                    avisos += 1
                    continue

                matricula, nome_row, cpf, email, arquivo_pdf = [str(x).strip() if x is not None else "" for x in row[:5]]

                if not validar_matricula(matricula):
                    escrever_log(f"ERRO: Matrícula inválida ({matricula}) para {nome_row}"); erros += 1; continue
                if not validar_email(email):
                    escrever_log(f"ERRO: E-mail inválido ({email}) para {nome_row}"); erros += 1; continue

                pdf_bytes = pdf_map.get(arquivo_pdf)
                if not pdf_bytes:
                    escrever_log(f"ERRO: PDF não encontrado ({arquivo_pdf}) para {nome_row}"); erros += 1; continue

                senha = limpar_cpf(cpf)
                if not senha:
                    escrever_log(f"ERRO: CPF inválido ({cpf}) para {nome_row}"); erros += 1; continue

                pdf_protegido = criptografar_pdf(pdf_bytes, senha)
                if not pdf_protegido:
                    escrever_log(f"ERRO: Falha ao proteger PDF {arquivo_pdf}"); erros += 1; continue

                anexo_base       = re.sub(r"[^a-zA-Z0-9_-]", "", remover_acentos(anexo_nome_base)) or "anexo"
                anexo_nome_final = f"{anexo_base}-{contador:04d}.pdf"
                zipf.writestr(anexo_nome_final, pdf_protegido)

                mensagem_final = (
                    f"Olá, {nome_row},\n\n{mensagem}\n\n"
                    f"Sua senha para abrir o anexo são os 6 primeiros dígitos do seu CPF.\n\n"
                    f"Atenciosamente,\n{nome}"
                )

                enviado = enviar_email(email, cc, assunto, mensagem_final, pdf_protegido, anexo_nome_final)
                if enviado:
                    escrever_log(f"SUCESSO: Enviado para {email} / arquivo: {anexo_nome_final}")
                    sucessos += 1; contador += 1
                else:
                    escrever_log(f"ERRO: Falha no envio para {email}"); erros += 1

                time.sleep(0.05)

            log_filename = f"log_criptografia_{datetime.now().strftime('%d%m%Y_%H%M%S')}.txt"
            zipf.writestr(log_filename, "\n".join(log).encode("utf-8"))

        escrever_log("=== FIM DO PROCESSAMENTO ===")
        zip_buffer.seek(0)

        zip_filename = f"PDFS_Criptografados_e_Log_{datetime.now().strftime('%d%m%Y_%H%M%S')}_{secrets.token_hex(4)}.zip"
        os.makedirs("temp_zips", exist_ok=True)
        zip_path = os.path.join("temp_zips", zip_filename)
        with open(zip_path, "wb") as f:
            f.write(zip_buffer.getvalue())

        session["zip_filename"] = zip_filename
        return render_template("envio_emails_criptografados.html", title="Envio Emails Criptografados",
            log=log, success=True, zip_ready=True, zip_filename=zip_filename,
            nome="", assunto="", cc="", mensagem="", anexo_nome="")

    return render_template("envio_emails_criptografados.html", title="Envio Emails Criptografados",
        log=log, nome="", assunto="", cc="", mensagem="", anexo_nome="")

@app.route("/proteger_multiplos_pdfs", methods=["GET", "POST"])
@requer_acesso
def proteger_multiplos_pdfs():
    if request.method == "POST":
        zip_file   = request.files.get("zip_file")
        dados_file = request.files.get("dados_file")

        if not zip_file or not dados_file:
            return render_template("proteger_multiplos_pdfs.html", error="Envie ZIP e XLSX.")

        linhas, erro = ler_arquivo_senhas(dados_file)
        if erro:
            return render_template("proteger_multiplos_pdfs.html", error=erro)

        try:
            zip_entrada = zipfile.ZipFile(zip_file)
        except:
            return render_template("proteger_multiplos_pdfs.html", error="ZIP inválido.")

        zip_saida_buffer = io.BytesIO()
        sucessos = erros = 0
        lista_zip = zip_entrada.namelist()

        with zipfile.ZipFile(zip_saida_buffer, "w", zipfile.ZIP_DEFLATED) as zip_saida:
            for nome_pdf, senha in linhas:
                nome_pdf = str(nome_pdf).strip()
                senha    = str(senha).strip()
                try:
                    pdf_encontrado = next(
                        (a for a in lista_zip if a.lower() == nome_pdf.lower()), None
                    )
                    if not pdf_encontrado:
                        print(f"✖ {nome_pdf} não encontrado no ZIP"); erros += 1; continue

                    pdf_protegido = criptografar_pdf(zip_entrada.read(pdf_encontrado), senha)
                    if not pdf_protegido:
                        print(f"✖ erro ao proteger {nome_pdf}"); erros += 1; continue

                    zip_saida.writestr(nome_pdf, pdf_protegido)
                    print(f"✔ {nome_pdf} protegido"); sucessos += 1
                except Exception as e:
                    print(f"✖ erro com {nome_pdf}: {e}"); erros += 1

        zip_saida_buffer.seek(0)
        nome_zip = f"PDFS_PROTEGIDOS_{datetime.now().strftime('%d%m%Y_%H%M%S')}_{secrets.token_hex(4)}.zip"
        os.makedirs("temp_zips", exist_ok=True)
        zip_path = os.path.join("temp_zips", nome_zip)
        with open(zip_path, "wb") as f:
            f.write(zip_saida_buffer.getvalue())

        session["zip_filename"] = nome_zip
        return render_template("proteger_multiplos_pdfs.html", success=True, zip_ready=True)

    return render_template("proteger_multiplos_pdfs.html", title="Proteger Múltiplos PDFs")

@app.route("/proteger_unico_pdf", methods=["GET", "POST"])
@requer_acesso
def proteger_unico_pdf():
    if request.method == "POST":
        pdf_file = request.files.get("pdf")
        senha    = request.form.get("senha")

        if not pdf_file or not senha:
            return render_template("proteger_unico_pdf.html", error="Envie PDF e senha.")

        try:
            pdf_protegido = criptografar_pdf(pdf_file.read(), senha)
            if not pdf_protegido:
                return render_template("proteger_unico_pdf.html", error="Erro ao proteger PDF.")

            os.makedirs("temp_zips", exist_ok=True)
            nome_pdf    = f"PDF_PROTEGIDO_{datetime.now().strftime('%d%m%Y_%H%M%S')}_{secrets.token_hex(4)}.pdf"
            caminho_pdf = os.path.join("temp_zips", nome_pdf)
            with open(caminho_pdf, "wb") as f:
                f.write(pdf_protegido)

            session["pdf_protegido"] = nome_pdf
            return render_template("proteger_unico_pdf.html", success=True, download_ready=True)

        except Exception as e:
            return render_template("proteger_unico_pdf.html", error=f"Erro ao processar: {str(e)}")

    return render_template("proteger_unico_pdf.html", title="Proteger Único PDF")

@app.route("/download_pdf_protegido")
def download_pdf_protegido():
    if not sessao_autenticada_viva():
        abort(403)

    nome_pdf = session.get("pdf_protegido")
    if not nome_pdf:
        return "Arquivo expirado", 404
    caminho = os.path.join("temp_zips", nome_pdf)
    if not os.path.exists(caminho):
        return "Arquivo não encontrado", 404
    return send_file(caminho, as_attachment=True, download_name=nome_pdf, mimetype="application/pdf")

@app.route("/separar_pdf", methods=["GET", "POST"])
@requer_acesso
def separar_pdf():
    if request.method == "POST":
        nome_busca      = request.form.get("nome_busca")
        prefixo_arquivo = request.form.get("prefixo_arquivo")
        pdf_file        = request.files.get("pdf_file")

        if not nome_busca or not prefixo_arquivo or not pdf_file or pdf_file.filename == "":
            return render_template("separar_pdf.html", title="Separar PDF",
                error="Por favor, preencha todos os campos e envie um arquivo PDF.",
                nome_busca=nome_busca, prefixo_arquivo=prefixo_arquivo)

        pdf_bytes, filename, erro = processar_pdf_separar(nome_busca, prefixo_arquivo, pdf_file)
        if erro:
            return render_template("separar_pdf.html", title="Separar PDF", error=erro,
                nome_busca=nome_busca, prefixo_arquivo=prefixo_arquivo)

        os.makedirs("temp_zips", exist_ok=True)
        nome_zip = f"PDF_Separado_{datetime.now().strftime('%d%m%Y_%H%M%S')}_{secrets.token_hex(4)}.zip"
        zip_path = os.path.join("temp_zips", nome_zip)
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
            zipf.writestr(filename, pdf_bytes)

        session["zip_filename"] = nome_zip
        return render_template("separar_pdf.html", title="Separar PDF",
            success=True, zip_ready=True, nome_busca="", prefixo_arquivo="")

    return render_template("separar_pdf.html", title="Separar PDF", nome_busca="", prefixo_arquivo="")

@app.route("/download_zip")
def download_zip():
    if not sessao_autenticada_viva():
        abort(403)

    zip_filename = session.get("zip_filename")
    if not zip_filename:
        return "Arquivo expirado", 404
    zip_path = os.path.join("temp_zips", zip_filename)
    if not os.path.exists(zip_path):
        return "Arquivo não encontrado", 404
    return send_file(zip_path, mimetype="application/zip", as_attachment=True, download_name=zip_filename)

@app.route("/agente_ia", methods=["GET", "POST"])
@requer_acesso
def agente_ia():
    global resumo_global
    resumo = None
    error  = None

    if request.method == "POST":
        if client is None:
            error = "API da OpenAI não configurada. Configure a OPENAI_API_KEY."
            return render_template("agente_ia.html", error=error, resumo=None)
        try:
            arquivo  = request.files.get("arquivo")
            pergunta = request.form.get("pergunta")

            if not arquivo:
                error = "Nenhum arquivo enviado."
                return render_template("agente_ia.html", error=error)

            texto = extract_text_from_pdf(arquivo)

            prompt = f"""
            Você é um agente especialista em análise de documentos.
            Gere:
            - Objetivo principal
            - Partes envolvidas
            - Datas importantes
            - Valores financeiros
            - Obrigações importantes

            Documento:
            {texto}
            """
            if pergunta:
                prompt += f"\n\nPergunta adicional:\n{pergunta}"

            resposta = client.chat.completions.create(
                model="gpt-4.1-mini",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=800
            )
            resumo        = resposta.choices[0].message.content
            resumo_global = resumo
            os.makedirs("temp_zips", exist_ok=True)
            resumo_filename = f"resumo_agente_ia_{datetime.now().strftime('%d%m%Y_%H%M%S')}_{secrets.token_hex(4)}.txt"
            resumo_path = os.path.join("temp_zips", resumo_filename)
            with open(resumo_path, "w", encoding="utf-8") as f:
                f.write(resumo or "")
            session["resumo_filename"] = resumo_filename

        except Exception as e:
            error = f"Erro ao processar: {str(e)}"

    return render_template("agente_ia.html", resumo=resumo, error=error)

@app.route("/baixar_resumo_pdf")
def baixar_resumo_pdf():
    if not sessao_autenticada_viva():
        abort(403)

    resumo_filename = session.get("resumo_filename")
    if not resumo_filename:
        return "Resumo expirado", 404

    resumo_path = os.path.join("temp_zips", resumo_filename)
    if not os.path.exists(resumo_path):
        return "Resumo nÃ£o encontrado", 404

    with open(resumo_path, "r", encoding="utf-8") as f:
        resumo = f.read()

    if not resumo.strip():
        return "Resumo vazio", 404

    buffer = io.BytesIO()
    doc    = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    style  = styles["Normal"]
    elements = []
    for linha in resumo.split("\n"):
        elements.append(Paragraph(linha, style))
        elements.append(Spacer(1, 0.2 * inch))
    doc.build(elements)
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name="Resumo_Agente_IA.pdf", mimetype="application/pdf")

# ─────────────────────────────────────────────
# COMPROVANTES — busca no Google Drive
# ─────────────────────────────────────────────

# ID da pasta raíz no Google Drive (configurado no .env)
GDRIVE_FOLDER_ID = os.getenv("GDRIVE_FOLDER_ID", "")


def parse_nome_comprovante(nome_arquivo: str) -> dict | None:
    nome_sem_ext = re.sub(r"\.pdf$", "", nome_arquivo, flags=re.IGNORECASE)
    partes = nome_sem_ext.split("_")
    
    if len(partes) < 6:
        return None

    estabelecimento_completo = partes[1].strip()
    empresa_resumida = estabelecimento_completo[:4] # Primeiros 4 caracteres
    
    data_raw = partes[2].strip()   # DDMMAAAA
    nome     = partes[3].strip()
    contadeb = partes[5].strip()   # Conta débito
    contacre = partes[6].strip()   # Conta crédito

    try:
        data_fmt = f"{data_raw[0:2]}/{data_raw[2:4]}/{data_raw[4:8]}"
        # Objeto datetime para comparação de período por calendário (AAAA-MM-DD)
        data_dt = datetime.strptime(data_raw, "%d%m%Y").date()
    except Exception:
        data_fmt = data_raw
        data_dt = None

    return {
        "empresa":         empresa_resumida,
        "estabelecimento": estabelecimento_completo,
        "data":            data_fmt,
        "data_raw":        data_raw,
        "data_dt":         data_dt,
        "funcionario":     nome,
        "contadeb":        contadeb,
        "contacre":        contacre,
        "arquivo":         nome_arquivo,
    }


def listar_arquivos_drive(folder_id: str) -> list[dict]:
    """
    Lista TODOS os arquivos recursivamente dentro de folder_id.
    Retorna lista de dicts com name e id.
    """
    servico   = obter_servico_drive()
    arquivos  = []
    pagina    = None

    while True:
        resp = servico.files().list(
            q=f"'{folder_id}' in parents and trashed=false",
            fields="nextPageToken, files(id, name, mimeType)",
            pageToken=pagina,
            pageSize=1000,
        ).execute()

        for item in resp.get("files", []):
            if item["mimeType"] == "application/vnd.google-apps.folder":
                # Pasta — lista recursivamente
                arquivos.extend(listar_arquivos_drive(item["id"]))
            else:
                arquivos.append({"id": item["id"], "name": item["name"]})

        pagina = resp.get("nextPageToken")
        if not pagina:
            break

    return arquivos

def buscar_comprovantes_drive(folder_id: str,
                               empresa="", estabelecimento="", data="",
                               funcionario="", contadeb="") -> list[dict]:
    todos         = listar_arquivos_drive(folder_id)
    empresa_u     = empresa.upper().strip()
    estab_u       = estabelecimento.upper().strip()
    data_f        = data.strip()
    data_num      = re.sub(r"\D", "", data_f)
    func_u        = funcionario.upper().strip()
    contadeb_f    = contadeb.strip()

    resultados = []
    for arq in todos:
        parsed = parse_nome_comprovante(arq["name"])
        if not parsed:
            continue

        # Aplica os filtros restritos aos 5 campos permitidos
        if empresa_u and empresa_u not in parsed["empresa"].upper():
            continue
        if estab_u and estab_u not in parsed["estabelecimento"].upper():
            continue
        if data_f and data_f not in parsed["data"] and data_num not in parsed["data_raw"]:
            continue
        if func_u and func_u not in parsed["funcionario"].upper():
            continue
        if contadeb_f and contadeb_f not in parsed["contadeb"]:
            continue

        resultados.append({
            "empresa":         parsed["empresa"],
            "estabelecimento": parsed["estabelecimento"],
            "data":            parsed["data"],
            "funcionario":     parsed["funcionario"],
            "contadeb":        parsed["contadeb"],
            "arquivo":         arq["name"],
            "drive_file_id":   arq["id"],
        })

    def sort_key(r):
        raw = re.sub(r"\D", "", r["data"])
        if len(raw) == 8:
            return raw[4:8] + raw[2:4] + raw[0:2]
        return raw
    resultados.sort(key=sort_key, reverse=True)

    return resultados

@app.route("/pesquisar_comprovantes", methods=["GET", "POST"])
@requer_acesso
def pesquisar_comprovantes():
    if request.method == "GET":
        session.pop("resultados_pesquisa", None)

    resultados = None
    filtros    = {}
    erro_busca = None

    if request.method == "POST" and request.form.get("acao") == "pesquisar":
        filtros = {
            "empresa":         request.form.get("empresa",        "").strip(),
            "estabelecimento": request.form.get("estabelecimento","").strip(),
            "data_inicio":     request.form.get("data_inicio",    "").strip(),
            "data_fim":        request.form.get("data_fim",       "").strip(),
            "funcionario":     request.form.get("funcionario",    "").strip(),
            "contadeb":        request.form.get("contadeb",       "").strip(),
            "contacre":        request.form.get("contacre",       "").strip(),
        }

        folder_id = GDRIVE_FOLDER_ID
        if not folder_id:
            erro_busca = "GDRIVE_FOLDER_ID não configurado no .env"
            resultados = []
        else:
            try:
                todos_arquivos = session.get("drive_cache_arquivos")
                
                if not todos_arquivos:
                    todos_arquivos = listar_arquivos_drive(folder_id)
                    session["drive_cache_arquivos"] = todos_arquivos

                empresa_u  = filtros["empresa"].upper().strip()
                estab_u    = filtros["estabelecimento"].upper().strip()
                func_u     = filtros["funcionario"].upper().strip()
                contadeb_f = filtros["contadeb"].strip()
                contacre_f = filtros["contacre"].strip()

                dt_inicio = datetime.strptime(filtros["data_inicio"], "%Y-%m-%d").date() if filtros["data_inicio"] else None
                dt_fim    = datetime.strptime(filtros["data_fim"], "%Y-%m-%d").date() if filtros["data_fim"] else None

                resultados = []
                for arq in todos_arquivos:
                    nome_arq = arq.get("name", "")
                    file_id = arq.get("id", "")
                    parsed = parse_nome_comprovante(nome_arq)
                    
                    # Fallback caso o nome do arquivo venha fora do padrão estrito do parse
                    if not parsed:
                        parsed = {
                            "empresa": nome_arq[:4].upper(),
                            "estabelecimento": nome_arq,
                            "data": "",
                            "data_dt": None,
                            "funcionario": "",
                            "contadeb": "",
                            "contacre": "",
                            "arquivo": nome_arq
                        }

                    if empresa_u and empresa_u not in parsed["empresa"].upper():
                        continue
                    if estab_u and estab_u not in parsed["estabelecimento"].upper():
                        continue
                    if func_u and func_u not in parsed["funcionario"].upper():
                        continue
                    if contadeb_f and contadeb_f not in str(parsed["contadeb"]):
                        continue
                    if contacre_f and contacre_f not in str(parsed["contacre"]):
                        continue

                    if parsed.get("data_dt"):
                        if dt_inicio and parsed["data_dt"] < dt_inicio:
                            continue
                        if dt_fim and parsed["data_dt"] > dt_fim:
                            continue
                    elif dt_inicio or dt_fim:
                        if filtros["data_inicio"] or filtros["data_fim"]:
                            pass

                    resultados.append({
                        "empresa":         parsed["empresa"],
                        "estabelecimento": parsed["estabelecimento"],
                        "data":            parsed["data"],
                        "funcionario":     parsed["funcionario"],
                        "contadeb":        parsed["contadeb"],
                        "contacre":        parsed["contacre"],
                        "arquivo":         nome_arq,
                        "drive_file_id":   file_id,
                    })

                def sort_key(r):
                    raw = re.sub(r"\D", "", str(r["data"]))
                    if len(raw) == 8:
                        return raw[4:8] + raw[2:4] + raw[0:2]
                    return raw
                resultados.sort(key=sort_key, reverse=True)

                session["resultados_pesquisa"] = resultados

            except Exception as e:
                print(f"Erro ao pesquisar no Google Drive: {e}")
                erro_busca = f"Erro ao acessar o Google Drive: {e}"
                resultados = []

    return render_template(
        "pesquisar_comprovantes.html",
        title="Pesquisar Comprovantes",
        resultados=resultados,
        filtros=filtros,
        erro_busca=erro_busca,
    )

@app.route("/visualizar_comprovante")
def visualizar_comprovante():
    if not sessao_autenticada_viva():
        abort(403)
    file_id      = request.args.get("file_id", "").strip()
    nome_arquivo = request.args.get("nome", "comprovante.pdf").strip()
    if not file_id:
        abort(403)
    try:
        buffer = baixar_arquivo_drive(file_id)
    except Exception as e:
        print(f"Erro ao buscar arquivo no Google Drive: {e}")
        abort(404)
    return send_file(buffer, mimetype="application/pdf", download_name=nome_arquivo)


@app.route("/baixar_comprovante")
def baixar_comprovante():
    if not sessao_autenticada_viva():
        abort(403)
    file_id      = request.args.get("file_id", "").strip()
    nome_arquivo = request.args.get("nome", "comprovante.pdf").strip()
    if not file_id:
        abort(403)
    try:
        buffer = baixar_arquivo_drive(file_id)
    except Exception as e:
        print(f"Erro ao buscar arquivo no Google Drive: {e}")
        abort(404)
    return send_file(buffer, mimetype="application/pdf", as_attachment=True, download_name=nome_arquivo)

@app.route("/baixar_todos_zip", methods=["POST"])
def baixar_todos_zip():
    if not sessao_autenticada_viva():
        abort(403)

    import json
    try:
        dados = json.loads(request.form.get("itens", "[]"))
    except Exception:
        dados = []

    if not dados:
        resultados = session.get("resultados_pesquisa", [])
        dados = [{"file_id": r.get("drive_file_id"), "nome": r.get("arquivo")} for r in resultados if r.get("drive_file_id")]

    if not dados:
        return "Nenhum arquivo para baixar.", 400

    memory_file = io.BytesIO()
    
    # Função auxiliar para baixar um arquivo individualmente na thread
    def baixar_unico(item):
        file_id = item.get("file_id", "")
        nome_arquivo = item.get("nome") or f"{file_id}.pdf"
        if not file_id:
            return None, None
        try:
            buf = baixar_arquivo_drive(file_id)
            return nome_arquivo, buf.read()
        except Exception as e:
            print(f"Erro ao baixar {nome_arquivo} do Google Drive: {e}")
            return None, None

    try:
        with zipfile.ZipFile(memory_file, "w", zipfile.ZIP_DEFLATED) as zf:
            # Baixa até 10 arquivos simultaneamente usando Threads
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                resultados_downloads = executor.map(baixar_unico, dados)
                
                for nome_arquivo, conteudo in resultados_downloads:
                    if nome_arquivo and conteudo:
                        zf.writestr(nome_arquivo, conteudo)

        memory_file.seek(0)
        timestamp = datetime.now().strftime("%d%m%Y_%H%M%S")
        return send_file(
            memory_file,
            mimetype="application/zip",
            as_attachment=True,
            download_name=f"comprovantes_{timestamp}.zip",
        )
    except Exception as e:
        print(f"Erro ao gerar ZIP: {e}")
        return f"Erro ao gerar arquivo ZIP: {e}", 500

# ─────────────────────────────────────────────
# ERRO 403
# ─────────────────────────────────────────────

@app.errorhandler(403)
def acesso_negado(e):
    return render_template("403.html"), 403

app.config['MAX_CONTENT_LENGTH'] = 200 * 1024 * 1024

if __name__ == "__main__":
    app.run(debug=True)