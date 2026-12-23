#!/usr/bin/env python3
"""
Dashboard de cuestionarios de ciberseguridad - SGP
--------------------------------------------------
Servidor ligero (solo librería estándar de Python 3.8+) que:

  1. Guarda cuestionarios (evaluaciones con nota o encuestas) y la lista de
     destinatarios, que se sube en CSV desde el panel.
  2. Envía por SMTP un correo a cada persona con un enlace personal a un
     formulario web (/c/<enlace>). El enlace identifica a quien responde.
  3. Recoge las respuestas, corrige las evaluaciones y sirve el panel
     (index.html) con quién ha respondido y las estadísticas.

Uso:
    python3 proxy.py                 # datos reales
    python3 proxy.py --demo          # datos simulados: no toca el disco ni envía correo
    python3 proxy.py --puerto 8092

Variables de entorno (ver dashboard-cuestionarios.env.ejemplo):
    SMTP_SERVIDOR, SMTP_PUERTO, SMTP_SEGURIDAD, SMTP_USUARIO, SMTP_CLAVE,
    SMTP_REMITENTE, SMTP_NOMBRE, SMTP_RESPONDER_A, SMTP_VERIFICAR_TLS
    DASH_CLAVE_ADMIN       Contraseña del modo administrador (crear, enviar, borrar)
    DASH_USUARIO           Usuario para ver el panel (opcional)
    DASH_CLAVE             Contraseña para ver el panel (opcional)
"""

import argparse
import base64
import copy
import csv
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import queue
import random
import re
import secrets
import smtplib
import socket
import ssl
import sys
import threading
import time
import unicodedata
import urllib.parse
from datetime import date, datetime, timedelta
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from html import escape
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import certificado

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
ARCHIVO_CONFIG = BASE / "config.json"
ARCHIVO_HTML = BASE / "index.html"
ARCHIVO_FORMULARIO = BASE / "formulario.html"
ARCHIVO_EJEMPLOS = BASE / "ejemplos.json"
ARCHIVO_ALMACEN = DATA / "almacen.json"
LOGOS = {"/logo-oscuro.png": BASE / "logo-oscuro.png", "/logo-claro.png": BASE / "logo-claro.png"}

MAX_SUBIDA = 4 * 1024 * 1024
HORAS_SESION_ADMIN = 8
TIPOS_PREGUNTA = ("unica", "multiple", "escala", "texto")
MAX_PREGUNTAS = 60
MAX_OPCIONES = 12
MAX_DESTINATARIOS = 5000
RE_EN_TEXTO = re.compile(r"(?:([^<>;,\n\t]*?)\s*<\s*)?([^\s<>;,\"'()]+@[^\s<>;,\"'()]+)")
RE_EMAIL = re.compile(r"^[^@\s<>\"',;]+@[^@\s<>\"',;]+\.[^@\s<>\"',;]+$")

CONFIG_POR_DEFECTO = {
    "puerto": 8092,
    "escucha": "0.0.0.0",
    "organizacion": "SGP",
    # Dirección con la que la plantilla llega al servidor; es la que va en los correos.
    # Ejemplo: "http://srvmonitoring03:8092". Vacío: la dirección desde la que se crea el envío.
    "url_base": "",
    # Nombre que se muestra bajo el reloj. Vacío: el nombre de la máquina.
    "nombre_servidor": "",
    # Nota mínima (0-100) para dar por superada una evaluación, si el cuestionario no fija otra.
    "aprobado": 70,
    # Segundos de espera entre un correo y el siguiente, para no saturar el servidor de correo.
    "pausa_envio_segundos": 1,
    # En las vistas por departamento no se muestra la nota de un grupo con menos respuestas que estas.
    "min_grupo": 5,
    # Nombre del programa en el certificado final, el de quien aprueba todos los cuestionarios de la saga.
    "programa": "Programa de concienciación en ciberseguridad",
    # Textos de los correos y del formulario.
    "firma": "Seguridad de la Información",
    "lema": "La defensa empieza y termina en cada uno de nosotros",
    "contacto": "cau@serviplana.es",
    # Nombre de cada empresa por dominio de correo, para quien no la traiga en el CSV.
    "empresas": {},
}


# ----------------------------------------------------------------- utilidades

def log(*partes):
    print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), *partes, flush=True)


def cargar_config():
    cfg = json.loads(json.dumps(CONFIG_POR_DEFECTO))
    if ARCHIVO_CONFIG.exists():
        try:
            propio = json.loads(ARCHIVO_CONFIG.read_text(encoding="utf-8"))
            for clave, valor in propio.items():
                if isinstance(valor, dict) and isinstance(cfg.get(clave), dict):
                    cfg[clave].update(valor)
                else:
                    cfg[clave] = valor
        except (ValueError, OSError) as e:
            log("AVISO: config.json no se pudo leer, uso valores por defecto:", e)
    return cfg


def normalizar(texto):
    """minúsculas, sin acentos, espacios y guiones a '_'"""
    t = unicodedata.normalize("NFKD", str(texto or "")).encode("ascii", "ignore").decode()
    return t.strip().lower().replace(" ", "_").replace("-", "_")


def ahora():
    return datetime.now().isoformat(timespec="seconds")


def texto(valor, tope):
    """Cadena sin caracteres de control y recortada."""
    t = "".join(c for c in str(valor if valor is not None else "") if c in "\n\t" or ord(c) >= 32)
    return t.strip()[:tope]


def una_linea(valor, tope):
    return re.sub(r"\s+", " ", texto(valor, tope))


def clave_admin():
    return os.environ.get("DASH_CLAVE_ADMIN", "").strip()


def empresa_de(email, cfg):
    dominio = email.rsplit("@", 1)[-1].lower()
    return (cfg.get("empresas") or {}).get(dominio, "")


def frase_envio(n):
    return "Se está enviando 1 correo" if n == 1 else "Se están enviando %d correos" % n


def id_destinatario(token):
    """Identificador que ve el panel. El enlace personal nunca sale del servidor."""
    return hashlib.sha256(token.encode()).hexdigest()[:12]


# -------------------------------------------------------------- cuestionarios

def limpiar_cuestionario(bruto, cfg):
    """Valida lo que llega del editor. Devuelve (cuestionario, error)."""
    if not isinstance(bruto, dict):
        return None, "No se pudo leer el cuestionario."
    titulo = una_linea(bruto.get("titulo"), 160)
    if not titulo:
        return None, "Falta el título del cuestionario."
    tipo = "encuesta" if bruto.get("tipo") == "encuesta" else "evaluacion"
    try:
        aprobado = max(0, min(100, int(float(bruto.get("aprobado", cfg.get("aprobado", 70))))))
    except (TypeError, ValueError):
        aprobado = int(cfg.get("aprobado", 70))
    preguntas, vistos = [], set()
    entrada = bruto.get("preguntas")
    if not isinstance(entrada, list) or not entrada:
        return None, "Añade al menos una pregunta."
    if len(entrada) > MAX_PREGUNTAS:
        return None, "Un cuestionario admite como mucho %d preguntas." % MAX_PREGUNTAS
    for n, p in enumerate(entrada, 1):
        if not isinstance(p, dict):
            return None, "La pregunta %d no se pudo leer." % n
        enunciado = texto(p.get("texto"), 600)
        if not enunciado:
            return None, "La pregunta %d no tiene enunciado." % n
        clase = p.get("tipo") if p.get("tipo") in TIPOS_PREGUNTA else "unica"
        pid = str(p.get("id") or "")
        if not re.fullmatch(r"[a-z0-9]{4,12}", pid) or pid in vistos:
            pid = secrets.token_hex(3)
        vistos.add(pid)
        limpia = {"id": pid, "texto": enunciado, "tipo": clase}
        if clase in ("unica", "multiple"):
            opciones, correctas = [], []
            marcadas = p.get("correctas") if isinstance(p.get("correctas"), list) else []
            for i, o in enumerate(p.get("opciones") if isinstance(p.get("opciones"), list) else []):
                o = una_linea(o, 300)
                if not o:
                    continue
                if i in marcadas:
                    correctas.append(len(opciones))
                opciones.append(o)
            if len(opciones) < 2:
                return None, "La pregunta %d necesita al menos dos opciones." % n
            if len(opciones) > MAX_OPCIONES:
                return None, "La pregunta %d tiene demasiadas opciones (máximo %d)." % (n, MAX_OPCIONES)
            limpia["opciones"] = opciones
            if tipo == "evaluacion":
                if not correctas:
                    return None, "Marca la respuesta correcta de la pregunta %d." % n
                if clase == "unica" and len(correctas) != 1:
                    return None, "La pregunta %d es de respuesta única: marca solo una correcta." % n
                limpia["correctas"] = correctas
                limpia["explicacion"] = texto(p.get("explicacion"), 800)
                limpia["tema"] = una_linea(p.get("tema"), 40)
        elif clase == "escala":
            limpia["min"] = una_linea(p.get("min"), 60) or "Nada"
            limpia["max"] = una_linea(p.get("max"), 60) or "Mucho"
        preguntas.append(limpia)
    if tipo == "evaluacion" and not any(p["tipo"] in ("unica", "multiple") for p in preguntas):
        return None, "Una evaluación necesita al menos una pregunta con respuesta correcta."
    return {
        "titulo": titulo,
        "descripcion": texto(bruto.get("descripcion"), 1200),
        "tipo": tipo,
        "aprobado": aprobado,
        "mostrar_resultado": bool(bruto.get("mostrar_resultado", True)),
        # Opciones en orden distinto para cada persona (solo tiene sentido en evaluaciones).
        "barajar": bool(bruto.get("barajar", True)) and tipo == "evaluacion",
        # Cuenta para el certificado final de la saga.
        "saga": bool(bruto.get("saga")) and tipo == "evaluacion",
        "preguntas": preguntas,
    }, None


def para_responder(c):
    """El cuestionario tal como lo ve quien responde: sin soluciones."""
    preguntas = []
    for p in c["preguntas"]:
        preguntas.append({k: v for k, v in p.items() if k not in ("correctas", "explicacion", "tema")})
    return {"titulo": c["titulo"], "descripcion": c.get("descripcion", ""), "tipo": c["tipo"],
            "barajar": bool(c.get("barajar")), "preguntas": preguntas}


def corregir(c, respuestas):
    """Limpia las respuestas y, si es una evaluación, las corrige.
    Devuelve (respuestas, aciertos, puntuables, sin_contestar)."""
    limpias, aciertos, puntuables, faltan = {}, 0, 0, []
    respuestas = respuestas if isinstance(respuestas, dict) else {}
    for n, p in enumerate(c["preguntas"], 1):
        v, clase = respuestas.get(p["id"]), p["tipo"]
        if clase == "unica":
            v = v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < len(p["opciones"]) else None
            if v is None:
                faltan.append(n)
        elif clase == "multiple":
            v = sorted({x for x in (v if isinstance(v, list) else [])
                        if isinstance(x, int) and not isinstance(x, bool) and 0 <= x < len(p["opciones"])})
            if not v:
                faltan.append(n)
        elif clase == "escala":
            v = v if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 5 else None
            if v is None:
                faltan.append(n)
        else:
            v = texto(v, 2000) if isinstance(v, str) else ""
        limpias[p["id"]] = v
        if c["tipo"] == "evaluacion" and clase in ("unica", "multiple"):
            puntuables += 1
            marcadas = [v] if clase == "unica" and v is not None else (v or [] if clase == "multiple" else [])
            if sorted(marcadas) == sorted(p.get("correctas", [])):
                aciertos += 1
    return limpias, aciertos, puntuables, faltan


def resultado_para_persona(c, d):
    """Lo que ve la persona después de responder."""
    r = {"respondido": d["respondido"], "tipo": c["tipo"]}
    if c["tipo"] != "evaluacion" or not c.get("mostrar_resultado", True):
        return r
    r.update({"nota": d.get("nota"), "aciertos": d.get("aciertos"), "puntuables": d.get("puntuables"),
              "aprobado": c.get("aprobado", 70), "detalle": []})
    for p in c["preguntas"]:
        if p["tipo"] not in ("unica", "multiple"):
            continue
        v = (d.get("respuestas") or {}).get(p["id"])
        marcadas = [v] if p["tipo"] == "unica" and v is not None else (v or [])
        r["detalle"].append({"id": p["id"], "marcadas": marcadas, "correctas": p.get("correctas", []),
                             "acierto": sorted(marcadas) == sorted(p.get("correctas", [])),
                             "explicacion": p.get("explicacion", "")})
    return r


# --------------------------------------------------------------- destinatarios

def leer_csv_personas(contenido, cfg):
    """CSV con correo, nombre, departamento y empresa. Admite ; , o tabulador y con o sin cabecera."""
    contenido = contenido.lstrip("﻿")
    lineas = [l for l in contenido.splitlines() if l.strip()]
    if not lineas:
        return [], "El fichero está vacío."
    primera = lineas[0]
    sep = max((";", ",", "\t"), key=primera.count)
    filas = list(csv.reader(io.StringIO("\n".join(lineas)), delimiter=sep))
    cab = [normalizar(c) for c in filas[0]]

    def buscar(exactas, contiene=(), sin=()):
        for nombre in exactas:
            if nombre in cab:
                return cab.index(nombre)
        for i, c in enumerate(cab):
            if any(t in c for t in contiene) and not any(t in c for t in sin):
                return i
        return None

    hay_cabecera = not any("@" in c for c in filas[0])
    if hay_cabecera:
        i_mail = buscar(("correo", "email", "mail", "e_mail", "correo_electronico", "userprincipalname", "upn"),
                        ("correo", "email", "principalname"), ("nick", "other", "alias"))
        i_nom = buscar(("nombre", "displayname", "nombre_completo", "nombre_para_mostrar", "name"),
                       ("nombre", "displayname"), ("usuario", "principal", "empresa", "depart"))
        i_dep = buscar(("departamento", "department", "area", "seccion"), ("depart",))
        i_emp = buscar(("empresa", "companyname", "company", "sociedad"), ("empresa", "company", "sociedad"))
        if i_mail is None and len(filas) > 1:   # sin columna reconocible: la que tenga una dirección
            i_mail = next((i for i, c in enumerate(filas[1]) if "@" in c), None)
        if i_mail is None:
            return [], "No encuentro la columna del correo. La cabecera debe tener una columna «correo» o «email»."
        filas = filas[1:]
    else:
        i_mail = next(i for i, c in enumerate(filas[0]) if "@" in c)
        resto = [i for i in range(len(filas[0])) if i != i_mail]
        i_nom, i_dep, i_emp = (resto + [None, None, None])[:3]

    def celda(fila, i, tope=120):
        return una_linea(fila[i], tope) if i is not None and i < len(fila) else ""

    personas, vistos, malas = [], set(), 0
    for fila in filas:
        email = celda(fila, i_mail, 254).lower()
        if not RE_EMAIL.match(email):
            malas += 1
            continue
        if email in vistos:
            continue
        vistos.add(email)
        nombre = celda(fila, i_nom) or email.split("@")[0].replace(".", " ").title()
        personas.append({"email": email, "nombre": nombre, "departamento": celda(fila, i_dep),
                         "empresa": celda(fila, i_emp) or empresa_de(email, cfg)})
    if not personas:
        return [], "No he encontrado ningún correo válido en el fichero."
    if len(personas) > MAX_DESTINATARIOS:
        return [], "El fichero tiene más de %d personas." % MAX_DESTINATARIOS
    return personas, ("%d fila(s) sin un correo válido se han omitido." % malas) if malas else ""


# ---------------------------------------------------------------------- correo

def smtp_config():
    e = os.environ.get
    servidor = e("SMTP_SERVIDOR", "").strip()
    try:
        puerto = int(e("SMTP_PUERTO", "25") or 25)
    except ValueError:
        puerto = 25
    seguridad = e("SMTP_SEGURIDAD", "").strip().lower()
    if seguridad not in ("auto", "starttls", "ssl", "ninguna"):
        seguridad = "ssl" if puerto == 465 else "auto"
    return {
        "servidor": servidor, "puerto": puerto, "seguridad": seguridad,
        "usuario": e("SMTP_USUARIO", "").strip(), "clave": e("SMTP_CLAVE", ""),
        "remitente": e("SMTP_REMITENTE", "").strip(), "nombre": e("SMTP_NOMBRE", "").strip(),
        "responder_a": e("SMTP_RESPONDER_A", "").strip(),
        "verificar": e("SMTP_VERIFICAR_TLS", "1").strip().lower() not in ("0", "no", "false"),
        "configurado": bool(servidor and RE_EMAIL.match(e("SMTP_REMITENTE", "").strip())),
    }


def conectar_smtp():
    c = smtp_config()
    if not c["configurado"]:
        raise RuntimeError("Falta configurar SMTP_SERVIDOR y SMTP_REMITENTE en el servidor.")
    contexto = ssl.create_default_context()
    if not c["verificar"]:
        contexto.check_hostname = False
        contexto.verify_mode = ssl.CERT_NONE
    if c["seguridad"] == "ssl":
        s = smtplib.SMTP_SSL(c["servidor"], c["puerto"], timeout=30, context=contexto)
    else:
        s = smtplib.SMTP(c["servidor"], c["puerto"], timeout=30)
        s.ehlo()
        if c["seguridad"] == "starttls" or (c["seguridad"] == "auto" and s.has_extn("starttls")):
            s.starttls(context=contexto)
            s.ehlo()
    if c["usuario"]:
        s.login(c["usuario"], c["clave"])
    return s


def explicar_error_smtp(e):
    if isinstance(e, smtplib.SMTPRecipientsRefused):
        return "El servidor de correo rechaza esta dirección."
    if isinstance(e, smtplib.SMTPAuthenticationError):
        return "El servidor de correo rechaza el usuario o la contraseña."
    if isinstance(e, smtplib.SMTPSenderRefused):
        return "El servidor de correo no permite enviar con ese remitente."
    if isinstance(e, ssl.SSLError):
        return "Fallo de cifrado con el servidor de correo (%s)." % (getattr(e, "reason", None) or e)
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "El servidor de correo no responde."
    if isinstance(e, OSError):
        return "No se pudo conectar con el servidor de correo (%s)." % (e.strerror or e)
    return una_linea(e, 200) or e.__class__.__name__


def fecha_larga(iso):
    meses = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre",
             "octubre", "noviembre", "diciembre"]
    try:
        d = date.fromisoformat(iso[:10])
    except (ValueError, TypeError):
        return ""
    return "%d de %s de %d" % (d.day, meses[d.month - 1], d.year)


def montar_correo(cfg, envio, d, token, recordatorio=False, prueba=False):
    c = smtp_config()
    enlace = envio["url_base"].rstrip("/") + "/c/" + token
    nombre_pila = (d.get("nombre") or "").split(" ")[0]
    asunto = una_linea(envio["asunto"], 180)
    if recordatorio:
        asunto = una_linea(envio.get("asunto_recordatorio"), 180) or "Recordatorio: " + asunto
    if prueba:
        asunto = "[PRUEBA] " + asunto
    mensaje = (envio.get("mensaje") or "").replace("{nombre}", nombre_pila)
    limite = fecha_larga(envio.get("limite") or "")
    n_preg = len(envio["cuestionario"]["preguntas"])
    cuantas = "1 pregunta" if n_preg == 1 else "%d preguntas" % n_preg
    firma, lema, contacto = cfg.get("firma", ""), cfg.get("lema", ""), cfg.get("contacto", "")
    servidor_enlace = urllib.parse.urlparse(enlace).netloc
    # Con una IP en url_base no se enseña la dirección en el correo: solo el botón y un enlace con texto.
    try:
        ipaddress.ip_address(urllib.parse.urlparse(enlace).hostname or "")
        con_nombre = False
    except ValueError:
        con_nombre = True

    plano = ["Hola%s:" % (" " + nombre_pila if nombre_pila else ""), ""]
    if recordatorio:
        plano += ["Te recordamos que tienes pendiente este cuestionario.", ""]
    if mensaje:
        plano += [mensaje, ""]
    plano += ["%s (%s)" % (envio["cuestionario"]["titulo"], cuantas), "Responder: " + enlace, ""]
    if limite:
        plano += ["Fecha límite: " + limite, ""]
    plano += ["El enlace es personal: no lo reenvíes.",
              ("Comprueba que la dirección empieza por %s. " % servidor_enlace if con_nombre else "")
              + "Nunca te pediremos tu contraseña.", ""]
    if firma:
        plano.append(firma)
    if lema:
        plano.append(lema)
    if contacto:
        plano.append("Dudas: " + contacto)

    def parrafos(t):
        return "".join('<p style="margin:0 0 14px">%s</p>' % escape(b).replace("\n", "<br>")
                       for b in re.split(r"\n\s*\n", t) if b.strip())

    hay_logo = LOGOS["/logo-oscuro.png"].exists()
    cabecera = ('<img src="cid:logo" alt="%s" height="44" style="display:block;border:0;height:44px;color:#FFFFFF;font-family:Segoe UI,Arial,sans-serif;font-size:18px;font-weight:bold">'
                % escape(cfg.get("organizacion", ""))) if hay_logo else (
        '<span style="font-size:20px;font-weight:bold;color:#FFFFFF">%s</span>' % escape(cfg.get("organizacion", "")))
    html = """<!doctype html><html lang="es"><body style="margin:0;padding:0;background:#EEF1F6">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="background:#EEF1F6"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:100%%;background:#FFFFFF;border:1px solid #D5DBE6">
<tr><td style="background:#1E2A44;padding:18px 28px;border-bottom:4px solid #C49A2A">%(cabecera)s</td></tr>
<tr><td style="padding:28px 28px 8px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:1.5;color:#172033">
<p style="margin:0 0 14px">Hola%(saludo)s:</p>
%(recordatorio)s%(mensaje)s
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="margin:6px 0 18px;background:#F3F5F9;border-left:4px solid #C49A2A"><tr><td style="padding:14px 16px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;color:#172033">
<strong>%(titulo)s</strong><br><span style="font-size:13px;color:#4D5B76">%(detalle)s</span></td></tr></table>
<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px"><tr><td bgcolor="#C49A2A" style="background:#C49A2A;border-radius:4px">
<a href="%(enlace)s" style="display:inline-block;padding:13px 26px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;font-weight:bold;color:#121A2C;text-decoration:none">Responder el cuestionario</a></td></tr></table>
%(alternativa)s
<p style="margin:0 0 14px;font-size:13px;color:#4D5B76">El enlace es personal: no lo reenvíes. %(comprueba)sNunca te pediremos tu contraseña.</p>
</td></tr>
<tr><td style="padding:16px 28px 24px;font-family:Segoe UI,Arial,sans-serif;font-size:13px;line-height:1.5;color:#4D5B76;border-top:1px solid #E4E8F0">
%(pie)s</td></tr>
</table></td></tr></table></body></html>""" % {
        "cabecera": cabecera,
        "saludo": " " + escape(nombre_pila) if nombre_pila else "",
        "recordatorio": '<p style="margin:0 0 14px"><strong>Te recordamos que tienes pendiente este cuestionario.</strong></p>' if recordatorio else "",
        "mensaje": parrafos(mensaje),
        "titulo": escape(envio["cuestionario"]["titulo"]),
        "detalle": escape(cuantas + (" · Fecha límite: " + limite if limite else "")),
        "enlace": escape(enlace, quote=True),
        "alternativa": ('<p style="margin:0 0 14px;font-size:13px;color:#4D5B76">Si el botón no funciona, copia esta dirección en el navegador:<br>'
                        '<a href="%s" style="color:#2F6FB3;word-break:break-all">%s</a></p>' % (escape(enlace, quote=True), escape(enlace)))
        if con_nombre else ('<p style="margin:0 0 14px;font-size:13px;color:#4D5B76">Si el botón no funciona, '
                            '<a href="%s" style="color:#2F6FB3">abre el cuestionario desde este enlace</a>.</p>' % escape(enlace, quote=True)),
        "comprueba": "Comprueba que la dirección empieza por <strong>%s</strong>. " % escape(servidor_enlace) if con_nombre else "",
        "pie": "<br>".join(x for x in (
            "<strong style=\"color:#172033\">%s</strong>" % escape(firma) if firma else "",
            "<em>%s</em>" % escape(lema) if lema else "",
            "Dudas: %s" % escape(contacto) if contacto else "") if x),
    }

    msg = EmailMessage()
    msg["Subject"] = asunto
    msg["From"] = formataddr((c["nombre"] or firma or "", c["remitente"]))
    msg["To"] = formataddr((una_linea(d.get("nombre"), 120), d["email"]))
    if c["responder_a"]:
        msg["Reply-To"] = c["responder_a"]
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=c["remitente"].rsplit("@", 1)[-1] or None)
    msg["X-Auto-Response-Suppress"] = "OOF, AutoReply"
    msg.set_content("\n".join(plano))
    msg.add_alternative(html, subtype="html")
    if hay_logo:
        try:
            msg.get_payload()[1].add_related(LOGOS["/logo-oscuro.png"].read_bytes(), "image", "png",
                                             cid="<logo>", filename="logo.png", disposition="inline")
        except OSError:
            pass
    return msg


def montar_correo_cert(cfg, envio, d, token, pdf, saga=None):
    """Correo de enhorabuena con el certificado adjunto y un enlace para volver a descargarlo."""
    c = smtp_config()
    nombre_pila = (d.get("nombre") or "").split(" ")[0]
    firma, lema, contacto = cfg.get("firma", ""), cfg.get("lema", ""), cfg.get("contacto", "")
    if saga:
        titulo = cfg.get("programa") or "Programa de concienciación en ciberseguridad"
        asunto = "Certificado: " + titulo
        frase = "Has completado el %s: has superado sus %d evaluaciones, con una nota media de %s sobre 100." % (
            titulo[0].lower() + titulo[1:], saga["total"], certificado.nota_texto(saga["media"]))
        enlace = envio["url_base"].rstrip("/") + "/cert/" + token + "/saga.pdf"
        fichero = "certificado-programa.pdf"
    else:
        titulo = envio["cuestionario"]["titulo"]
        asunto = "Certificado: " + titulo
        frase = "Has superado «%s» con una nota de %s sobre 100." % (titulo, certificado.nota_texto(d.get("nota")))
        enlace = envio["url_base"].rstrip("/") + "/cert/" + token + ".pdf"
        fichero = "certificado.pdf"
    plano = ["Enhorabuena%s:" % (", " + nombre_pila if nombre_pila else ""), "", frase,
             "Te adjuntamos tu certificado. También puedes descargarlo aquí: " + enlace, ""]
    plano += [x for x in (firma, lema, "Dudas: " + contacto if contacto else "") if x]
    hay_logo = LOGOS["/logo-oscuro.png"].exists()
    cabecera = ('<img src="cid:logo" alt="%s" height="44" style="display:block;border:0;height:44px;color:#FFFFFF;font-family:Segoe UI,Arial,sans-serif;font-size:18px;font-weight:bold">'
                % escape(cfg.get("organizacion", ""))) if hay_logo else (
        '<span style="font-size:20px;font-weight:bold;color:#FFFFFF">%s</span>' % escape(cfg.get("organizacion", "")))
    html = """<!doctype html><html lang="es"><body style="margin:0;padding:0;background:#EEF1F6">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" style="background:#EEF1F6"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:100%%;background:#FFFFFF;border:1px solid #D5DBE6">
<tr><td style="background:#1E2A44;padding:18px 28px;border-bottom:4px solid #C49A2A">%(cabecera)s</td></tr>
<tr><td style="padding:28px 28px 8px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;line-height:1.5;color:#172033">
<p style="margin:0 0 14px"><strong>Enhorabuena%(saludo)s:</strong></p>
<p style="margin:0 0 14px">%(frase)s</p>
<p style="margin:0 0 18px">Te adjuntamos tu certificado en PDF.</p>
<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px"><tr><td bgcolor="#C49A2A" style="background:#C49A2A;border-radius:4px">
<a href="%(enlace)s" style="display:inline-block;padding:13px 26px;font-family:Segoe UI,Arial,sans-serif;font-size:15px;font-weight:bold;color:#121A2C;text-decoration:none">Ver o descargar el certificado</a></td></tr></table>
<p style="margin:0 0 14px;font-size:13px;color:#4D5B76">El enlace es personal: no lo reenvíes.</p>
</td></tr>
<tr><td style="padding:16px 28px 24px;font-family:Segoe UI,Arial,sans-serif;font-size:13px;line-height:1.5;color:#4D5B76;border-top:1px solid #E4E8F0">
%(pie)s</td></tr>
</table></td></tr></table></body></html>""" % {
        "cabecera": cabecera, "saludo": ", " + escape(nombre_pila) if nombre_pila else "",
        "frase": escape(frase), "enlace": escape(enlace, quote=True),
        "pie": "<br>".join(x for x in (
            "<strong style=\"color:#172033\">%s</strong>" % escape(firma) if firma else "",
            "<em>%s</em>" % escape(lema) if lema else "",
            "Dudas: %s" % escape(contacto) if contacto else "") if x),
    }
    msg = EmailMessage()
    msg["Subject"] = una_linea(asunto, 180)
    msg["From"] = formataddr((c["nombre"] or firma or "", c["remitente"]))
    msg["To"] = formataddr((una_linea(d.get("nombre"), 120), d["email"]))
    if c["responder_a"]:
        msg["Reply-To"] = c["responder_a"]
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=c["remitente"].rsplit("@", 1)[-1] or None)
    msg["X-Auto-Response-Suppress"] = "OOF, AutoReply"
    msg.set_content("\n".join(plano))
    msg.add_alternative(html, subtype="html")
    if hay_logo:
        try:
            msg.get_payload()[1].add_related(LOGOS["/logo-oscuro.png"].read_bytes(), "image", "png",
                                             cid="<logo>", filename="logo.png", disposition="inline")
        except OSError:
            pass
    msg.add_attachment(pdf, maintype="application", subtype="pdf", filename=fichero)
    return msg


def formato_codigo(digest):
    c = digest.upper()[:10]
    return c[:5] + "-" + c[5:]


# --------------------------------------------------------------------- estado

class Estado:
    """Todo lo que guarda el servidor, protegido por un cerrojo."""

    def __init__(self, cfg, demo):
        self.cfg, self.demo = cfg, demo
        self.cerrojo = threading.RLock()
        self.cola = queue.Queue()
        self.datos = {"cuestionarios": {}, "personas": {}, "envios": {}, "saga_enviados": {}}
        self.tokens = {}   # enlace personal -> id del envío
        self.saga_cola = set()   # correos con el certificado final esperando a salir
        if demo:
            self.datos = datos_demo(cfg)
        elif ARCHIVO_ALMACEN.exists():
            try:
                leido = json.loads(ARCHIVO_ALMACEN.read_text(encoding="utf-8"))
                for k in list(self.datos):
                    if isinstance(leido.get(k), dict):
                        self.datos[k] = leido[k]
                if isinstance(leido.get("secreto"), str):
                    self.datos["secreto"] = leido["secreto"]
                if isinstance(leido.get("no_duplicados"), list):
                    self.datos["no_duplicados"] = leido["no_duplicados"]
            except (ValueError, OSError) as e:
                log("ERROR: no se pudo leer", ARCHIVO_ALMACEN, "-", e)
                raise SystemExit("No arranco para no pisar los datos. Revisa o aparta data/almacen.json.")
        self.datos.setdefault("saga_enviados", {})
        if not self.datos.get("secreto"):
            self.datos["secreto"] = secrets.token_hex(16)
            if not demo and ARCHIVO_ALMACEN.exists():
                self.guardar()
        for eid, envio in self.datos["envios"].items():
            for token, d in envio["destinatarios"].items():
                self.tokens[token] = eid
                d["cola"] = False   # lo que quedó a medias al parar el servicio
                d["cert_cola"] = False
        if not demo and self.rellenar_temas():
            log("Temas de la saga asignados a preguntas que no lo tenían.")
        threading.Thread(target=self.cartero, daemon=True).start()

    def rellenar_temas(self):
        """Pone el tema de la saga a las preguntas ya cargadas o ya enviadas que no lo tengan."""
        try:
            saga = json.loads(ARCHIVO_EJEMPLOS.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        temas = {p["texto"]: p["tema"] for c in saga for p in c.get("preguntas", []) if p.get("tema")}
        de_saga = {c["titulo"] for c in saga if c.get("saga")}
        n = 0
        with self.cerrojo:
            for c in self.datos["cuestionarios"].values():
                if "saga" not in c and c.get("tipo") == "evaluacion":
                    c["saga"] = c["titulo"] in de_saga
                    n += 1
            for c in list(self.datos["cuestionarios"].values()) + [e["cuestionario"] for e in self.datos["envios"].values()]:
                for p in c.get("preguntas", []):
                    if "correctas" in p and not p.get("tema") and p["texto"] in temas:
                        p["tema"] = temas[p["texto"]]
                        n += 1
            if n:
                self.guardar()
        return n

    def guardar(self):
        if self.demo:
            return
        with self.cerrojo:
            DATA.mkdir(exist_ok=True)
            tmp = ARCHIVO_ALMACEN.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.datos, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, ARCHIVO_ALMACEN)

    # ---- envío de correos

    def encolar(self, envio_id, tokens):
        with self.cerrojo:
            envio = self.datos["envios"].get(envio_id)
            if not envio:
                return 0
            n = 0
            for t in tokens:
                d = envio["destinatarios"].get(t)
                if d and not d.get("cola") and not d.get("respondido"):
                    d["cola"] = True
                    d["error"] = ""
                    self.cola.put((envio_id, t, "correo"))
                    n += 1
            self.guardar()
            return n

    def cartero(self):
        """Hilo único que envía los correos de uno en uno: cuestionarios, recordatorios y certificados."""
        smtp = None
        while True:
            try:
                envio_id, token, tipo = self.cola.get(timeout=20)
            except queue.Empty:
                if smtp:
                    try:
                        smtp.quit()
                    except Exception:
                        pass
                    smtp = None
                continue
            with self.cerrojo:
                envio = self.datos["envios"].get(envio_id)
                d = envio["destinatarios"].get(token) if envio else None
                if not d:
                    continue
                if tipo == "correo" and not d.get("cola"):
                    continue
                msg, fallo = None, ""
                try:
                    if tipo == "correo":
                        if not self.demo:
                            msg = montar_correo(self.cfg, envio, d, token, recordatorio=bool(d.get("enviado")))
                    else:
                        info = self.saga_de(d["email"]) if tipo == "saga" else None
                        if tipo == "saga" and not info["completa"]:
                            raise ValueError("La persona ya no tiene la saga completa.")
                        if tipo == "cert" and not self.aprobado(envio, d):
                            raise ValueError("La persona no ha aprobado este cuestionario.")
                        pdf = self.pdf_saga(d["email"], d.get("nombre", ""), envio) if tipo == "saga" else self.pdf_cert(envio, d, token)
                        if not self.demo:
                            msg = montar_correo_cert(self.cfg, envio, d, token, pdf, saga=info)
                except Exception as e:
                    fallo = explicar_error_smtp(e)
                if fallo:
                    self.anotar_envio(tipo, d, fallo)
                    self.guardar()
                    continue
            error = ""
            if self.demo:
                time.sleep(0.05)
            else:
                for intento in (1, 2):
                    try:
                        if smtp is None:
                            smtp = conectar_smtp()
                        smtp.send_message(msg)
                        error = ""
                        break
                    except smtplib.SMTPRecipientsRefused as e:
                        error = explicar_error_smtp(e)
                        break
                    except Exception as e:
                        error = explicar_error_smtp(e)
                        try:
                            if smtp:
                                smtp.close()
                        except Exception:
                            pass
                        smtp = None
                        if intento == 2 or isinstance(e, (RuntimeError, smtplib.SMTPAuthenticationError)):
                            break
                        time.sleep(2)
            with self.cerrojo:
                if error:
                    log("AVISO: no se pudo enviar a", d["email"], "(%s) -" % tipo, error)
                self.anotar_envio(tipo, d, error)
                self.guardar()
            if not self.demo:
                time.sleep(max(0.0, float(self.cfg.get("pausa_envio_segundos", 1))))

    def anotar_envio(self, tipo, d, error):
        """Deja constancia de cómo ha ido un correo. Se llama con el cerrojo cogido."""
        if tipo == "correo":
            d["cola"] = False
            if error:
                d["error"] = error
            else:
                if d.get("enviado"):
                    d["recordatorios"] = int(d.get("recordatorios", 0)) + 1
                    d["ultimo_recordatorio"] = ahora()
                else:
                    d["enviado"] = ahora()
                d["error"] = ""
        elif tipo == "cert":
            d["cert_cola"] = False
            d["cert_error"] = error
            if not error:
                d["cert_enviado"] = ahora()
        else:
            self.saga_cola.discard(d["email"])
            anterior = self.datos["saga_enviados"].get(d["email"], {})
            self.datos["saga_enviados"][d["email"]] = {"enviado": anterior.get("enviado") if error else ahora(), "error": error}

    # ---- certificados

    def aprobado(self, envio, d):
        c = envio["cuestionario"]
        return bool(c["tipo"] == "evaluacion" and d.get("respondido") and d.get("nota") is not None
                    and d["nota"] >= c.get("aprobado", 70))

    def lista_saga(self):
        saga = [c for c in self.datos["cuestionarios"].values() if c.get("saga") and c["tipo"] == "evaluacion"]
        return sorted(saga, key=lambda c: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", normalizar(c["titulo"]))])

    def saga_de(self, email):
        """Qué cuestionarios de la saga ha aprobado una persona, con su mejor nota en cada uno."""
        saga, hechos = self.lista_saga(), {}
        for e in self.datos["envios"].values():
            for c in saga:
                if e["cuestionario"].get("id") != c["id"] and e["cuestionario"]["titulo"] != c["titulo"]:
                    continue
                for d in e["destinatarios"].values():
                    if d["email"] == email and self.aprobado(e, d):
                        mejor = hechos.get(c["id"])
                        if not mejor or d["nota"] > mejor["nota"]:
                            hechos[c["id"]] = {"nota": d["nota"], "fecha": d["respondido"]}
        completa = bool(saga) and len(hechos) == len(saga)
        return {"total": len(saga), "hechos": len(hechos), "completa": completa,
                "media": round(sum(h["nota"] for h in hechos.values()) / len(hechos), 1) if hechos else None,
                "fecha": max((h["fecha"] for h in hechos.values()), default="")}

    def codigo_cert(self, token):
        return formato_codigo(hashlib.sha256(("cert:" + token).encode()).hexdigest())

    def codigo_saga(self, email):
        return formato_codigo(hashlib.sha256(("saga:%s:%s" % (self.datos["secreto"], email)).encode()).hexdigest())

    def _pdf(self, envio, codigo, **campos):
        """En el PDF solo se imprime la dirección de verificación si el servidor tiene nombre, no una IP."""
        base = (envio.get("url_base") or "").rstrip("/")
        verificar = ""
        try:
            ipaddress.ip_address(urllib.parse.urlparse(base).hostname or "")
        except ValueError:
            if base:
                verificar = "Verificación: %s/v/%s" % (base, codigo.replace("-", ""))
        try:
            logo = LOGOS["/logo-oscuro.png"].read_bytes()
        except OSError:
            logo = None
        return certificado.crear_pdf(organizacion=self.cfg.get("organizacion", ""), firma=self.cfg.get("firma", ""),
                                     lema=self.cfg.get("lema", ""), codigo=codigo, verificar=verificar, logo=logo, **campos)

    def pdf_cert(self, envio, d, token):
        return self._pdf(envio, self.codigo_cert(token), nombre=d.get("nombre") or d["email"],
                         antes="ha superado la evaluación", titulo=envio["cuestionario"]["titulo"],
                         despues="con una nota de %s sobre 100" % certificado.nota_texto(d["nota"]), fecha=d["respondido"])

    def pdf_saga(self, email, nombre, envio):
        info = self.saga_de(email)
        return self._pdf(envio, self.codigo_saga(email), nombre=nombre or email, subtitulo="de finalización del programa",
                         antes="ha completado el", titulo=self.cfg.get("programa") or "Programa de concienciación en ciberseguridad",
                         despues="al superar sus %d evaluaciones, con una nota media de %s sobre 100" % (
                             info["total"], certificado.nota_texto(info["media"])), fecha=info["fecha"])

    def certificado_publico(self, token, saga):
        """PDF para quien abre su enlace personal. Devuelve None si no le corresponde."""
        with self.cerrojo:
            envio = self.datos["envios"].get(self.tokens.get(token, ""))
            d = envio["destinatarios"].get(token) if envio else None
            if not d:
                return None
            if saga:
                return self.pdf_saga(d["email"], d.get("nombre", ""), envio) if self.saga_de(d["email"])["completa"] else None
            return self.pdf_cert(envio, d, token) if self.aprobado(envio, d) else None

    def certificado_admin(self, eid, did, saga):
        with self.cerrojo:
            envio = self.datos["envios"].get(eid)
            for token, d in (envio["destinatarios"].items() if envio else ()):
                if id_destinatario(token) == did:
                    return self.certificado_publico(token, saga)
        return None

    def verificar(self, codigo):
        """Datos de un certificado a partir de su código, o None."""
        codigo = re.sub(r"[^A-Z0-9]", "", codigo.upper())
        if len(codigo) != 10:
            return None
        codigo = codigo[:5] + "-" + codigo[5:]
        with self.cerrojo:
            vistos = {}
            for e in self.datos["envios"].values():
                for token, d in e["destinatarios"].items():
                    vistos.setdefault(d["email"], d.get("nombre", ""))
                    if self.aprobado(e, d) and hmac.compare_digest(self.codigo_cert(token), codigo):
                        return {"nombre": d.get("nombre", ""), "titulo": e["cuestionario"]["titulo"],
                                "nota": d["nota"], "fecha": d["respondido"]}
            for email, nombre in vistos.items():
                if hmac.compare_digest(self.codigo_saga(email), codigo):
                    info = self.saga_de(email)
                    if info["completa"]:
                        return {"nombre": nombre, "titulo": self.cfg.get("programa", ""), "nota": info["media"], "fecha": info["fecha"]}
        return None

    def encolar_cert(self, envio_id, tokens, tipo="cert"):
        """Se llama con el cerrojo cogido. Devuelve cuántos certificados entran en la cola."""
        envio, n = self.datos["envios"].get(envio_id), 0
        for t in tokens:
            d = envio["destinatarios"].get(t) if envio else None
            if not d:
                continue
            if tipo == "cert":
                if d.get("cert_cola") or not self.aprobado(envio, d):
                    continue
                d["cert_cola"], d["cert_error"] = True, ""
            else:
                if d["email"] in self.saga_cola or not self.saga_de(d["email"])["completa"]:
                    continue
                self.saga_cola.add(d["email"])
            self.cola.put((envio_id, t, tipo))
            n += 1
        return n

    def enviar_certificados(self, eid, a):
        """a: 'aprobados' (los que aún no lo tienen) o lista de ids (se reenvía aunque ya lo tengan)."""
        with self.cerrojo:
            envio = self.datos["envios"].get(eid)
            if not envio:
                return {"ok": False, "mensaje": "Ese envío ya no existe."}
            if not (self.demo or smtp_config()["configurado"]):
                return {"ok": False, "mensaje": "El correo no está configurado en el servidor."}
            elegidos = [t for t, d in envio["destinatarios"].items() if self.aprobado(envio, d) and (
                (a == "aprobados" and not d.get("cert_enviado")) or (isinstance(a, list) and id_destinatario(t) in a))]
            n = self.encolar_cert(eid, elegidos)
            self.guardar()
        if not n:
            return {"ok": False, "mensaje": "No hay nadie a quien enviar el certificado."}
        return {"ok": True, "mensaje": "Se está enviando 1 certificado." if n == 1 else "Se están enviando %d certificados." % n}

    def enviar_saga(self, emails):
        """emails: lista de correos, o 'todos' para quien la tenga completa y aún no lo haya recibido."""
        with self.cerrojo:
            if not (self.demo or smtp_config()["configurado"]):
                return {"ok": False, "mensaje": "El correo no está configurado en el servidor."}
            ultimo = {}   # correo -> (fecha, envío, enlace) de su respuesta más reciente
            for eid, e in self.datos["envios"].items():
                for token, d in e["destinatarios"].items():
                    if d.get("respondido") and d["respondido"] > ultimo.get(d["email"], ("",))[0]:
                        ultimo[d["email"]] = (d["respondido"], eid, token)
            n = 0
            for email, (_, eid, token) in ultimo.items():
                if emails == "todos":
                    if (self.datos["saga_enviados"].get(email) or {}).get("enviado"):
                        continue
                elif email not in emails:
                    continue
                n += self.encolar_cert(eid, [token], "saga")
        if not n:
            return {"ok": False, "mensaje": "No hay nadie con la saga completa a quien enviar el certificado."}
        return {"ok": True, "mensaje": "Se está enviando 1 certificado del programa." if n == 1 else "Se están enviando %d certificados del programa." % n}

    # ---- lo que ve el panel

    def cerrado(self, envio):
        return envio.get("estado") == "cerrado" or bool(envio.get("limite") and date.today().isoformat() > envio["limite"])

    def para_panel(self, admin):
        with self.cerrojo:
            envios = []
            for e in sorted(self.datos["envios"].values(), key=lambda x: x["creado"], reverse=True):
                dest = []
                for token, d in e["destinatarios"].items():
                    fila = {k: d.get(k) for k in ("email", "nombre", "departamento", "empresa", "enviado", "error",
                                                  "abierto", "respondido", "respuestas", "nota", "aciertos",
                                                  "puntuables", "ultimo_recordatorio", "cert_enviado", "cert_error")}
                    fila["cert_cola"] = bool(d.get("cert_cola"))
                    fila["id"] = id_destinatario(token)
                    fila["recordatorios"] = int(d.get("recordatorios", 0))
                    fila["cola"] = bool(d.get("cola"))
                    dest.append(fila)
                dest.sort(key=lambda x: normalizar(x["nombre"]))
                envios.append({"id": e["id"], "titulo": e["titulo"], "asunto": e["asunto"], "mensaje": e.get("mensaje", ""),
                               "limite": e.get("limite", ""), "creado": e["creado"], "url_base": e.get("url_base", ""),
                               "asunto_recordatorio": e.get("asunto_recordatorio", ""),
                               "cert_auto": bool(e.get("cert_auto")),
                               "cerrado": self.cerrado(e), "cierre_manual": e.get("estado") == "cerrado",
                               "cuestionario": e["cuestionario"], "destinatarios": dest})
            c = smtp_config()
            return {
                "generado": ahora(),
                "organizacion": self.cfg.get("organizacion", ""),
                "servidor": self.cfg.get("nombre_servidor") or socket.gethostname(),
                "demo": self.demo,
                "admin": admin,
                "admin_activo": self.demo or bool(clave_admin()),
                "aprobado": self.cfg.get("aprobado", 70),
                "min_grupo": max(1, int(self.cfg.get("min_grupo", 5) or 1)),
                "programa": self.cfg.get("programa", ""),
                "saga": [{"id": c["id"], "titulo": c["titulo"]} for c in self.lista_saga()],
                "saga_enviados": dict(self.datos["saga_enviados"]),
                "saga_cola": sorted(self.saga_cola),
                "no_duplicados": list(self.datos.get("no_duplicados", [])),
                "url_base": self.cfg.get("url_base", ""),
                "correo": {"configurado": self.demo or c["configurado"], "servidor": c["servidor"], "puerto": c["puerto"],
                           "remitente": c["remitente"], "seguridad": c["seguridad"]},
                "cuestionarios": sorted(self.datos["cuestionarios"].values(), key=lambda x: x.get("modificado", ""), reverse=True),
                "personas": sorted(self.datos["personas"].values(), key=lambda x: normalizar(x["nombre"])),
                "envios": envios,
            }

    # ---- acciones del administrador

    def guardar_cuestionario(self, bruto):
        limpio, error = limpiar_cuestionario(bruto, self.cfg)
        if error:
            return {"ok": False, "mensaje": error}
        with self.cerrojo:
            cid = str((bruto or {}).get("id") or "")
            anterior = self.datos["cuestionarios"].get(cid)
            if not anterior:
                cid = secrets.token_hex(4)
            limpio.update({"id": cid, "creado": anterior["creado"] if anterior else ahora(), "modificado": ahora()})
            self.datos["cuestionarios"][cid] = limpio
            self.guardar()
        return {"ok": True, "mensaje": "Cuestionario guardado.", "id": cid}

    def borrar_cuestionario(self, cid):
        with self.cerrojo:
            if not self.datos["cuestionarios"].pop(cid, None):
                return {"ok": False, "mensaje": "Ese cuestionario ya no existe."}
            self.guardar()
        return {"ok": True, "mensaje": "Cuestionario borrado. Los envíos ya hechos conservan su copia."}

    def duplicar_cuestionario(self, cid):
        with self.cerrojo:
            original = self.datos["cuestionarios"].get(cid)
            if not original:
                return {"ok": False, "mensaje": "Ese cuestionario ya no existe."}
            copia = copy.deepcopy(original)
            copia.update({"id": secrets.token_hex(4), "titulo": (original["titulo"] + " (copia)")[:160],
                          "creado": ahora(), "modificado": ahora()})
            self.datos["cuestionarios"][copia["id"]] = copia
            self.guardar()
        return {"ok": True, "mensaje": "Cuestionario duplicado.", "id": copia["id"]}

    def cargar_ejemplos(self):
        try:
            ejemplos = json.loads(ARCHIVO_EJEMPLOS.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"ok": False, "mensaje": "No se encuentra ejemplos.json en el servidor."}
        n = 0
        with self.cerrojo:
            titulos = {c["titulo"] for c in self.datos["cuestionarios"].values()}
            for bruto in ejemplos:
                limpio, error = limpiar_cuestionario(bruto, self.cfg)
                if error or limpio["titulo"] in titulos:
                    continue
                limpio.update({"id": secrets.token_hex(4), "creado": ahora(), "modificado": ahora()})
                self.datos["cuestionarios"][limpio["id"]] = limpio
                n += 1
            self.guardar()
        return {"ok": True, "mensaje": "%d cuestionario(s) de la saga añadidos." % n if n else "La saga ya estaba cargada."}

    def subir_personas(self, contenido, reemplazar, departamento="", empresa=""):
        """departamento y empresa: valor para las filas del CSV que no lo traigan."""
        personas, aviso = leer_csv_personas(contenido, self.cfg)
        if not personas:
            return {"ok": False, "mensaje": aviso}
        departamento, empresa = una_linea(departamento, 120), una_linea(empresa, 120)
        with self.cerrojo:
            if reemplazar:
                self.datos["personas"] = {}
            antes = len(self.datos["personas"])
            if len(set(self.datos["personas"]) | {p["email"] for p in personas}) > MAX_DESTINATARIOS:
                return {"ok": False, "mensaje": "La lista superaría las %d personas." % MAX_DESTINATARIOS}
            for p in personas:
                antes_p = self.datos["personas"].get(p["email"]) or {}
                # Un CSV sin departamento o empresa no borra lo que ya tuviera la persona.
                p["departamento"] = p["departamento"] or departamento or antes_p.get("departamento", "")
                p["empresa"] = p["empresa"] or empresa or antes_p.get("empresa", "")
                self.datos["personas"][p["email"]] = p
            total = len(self.datos["personas"])
            self.guardar()
        return {"ok": True, "mensaje": ("%d persona(s) leídas: %d nuevas, %d en la lista. %s" % (
            len(personas), total - antes if not reemplazar else len(personas), total, aviso)).strip()}

    def anadir_personas(self, bruto, nombre, departamento, empresa):
        """Alta a mano: una o varias direcciones, sueltas o como «Nombre <correo>» (copiadas de Outlook)."""
        departamento, empresa, nombre = una_linea(departamento, 120), una_linea(empresa, 120), una_linea(nombre, 120)
        encontrados = RE_EN_TEXTO.findall(str(bruto or "")[:200000])
        personas, malas = {}, 0
        for junto, email in encontrados:
            email = email.strip(".").lower()
            if not RE_EMAIL.match(email):
                malas += 1
                continue
            personas[email] = una_linea(junto.strip(" \"'"), 120)
        if not personas:
            return {"ok": False, "mensaje": "No he encontrado ninguna dirección de correo válida."}
        with self.cerrojo:
            if len(set(self.datos["personas"]) | set(personas)) > MAX_DESTINATARIOS:
                return {"ok": False, "mensaje": "La lista superaría las %d personas." % MAX_DESTINATARIOS}
            nuevas = 0
            for email, junto in personas.items():
                antes = self.datos["personas"].get(email)
                nuevas += 0 if antes else 1
                p = dict(antes or {"email": email, "nombre": "", "departamento": "", "empresa": ""})
                propio = junto or (nombre if len(personas) == 1 else "")
                p["nombre"] = propio or p["nombre"] or email.split("@")[0].replace(".", " ").title()
                p["departamento"] = departamento or p["departamento"]
                p["empresa"] = empresa or p["empresa"] or empresa_de(email, self.cfg)
                self.datos["personas"][email] = p
            self.guardar()
        return {"ok": True, "mensaje": ("%d persona(s) añadidas y %d actualizadas.%s" % (
            nuevas, len(personas) - nuevas, " %d dirección(es) no válidas omitidas." % malas if malas else "")).strip()}

    def agrupar_personas(self, emails, cuerpo):
        """Cambia el departamento o la empresa de las personas marcadas."""
        cambios = {k: una_linea(cuerpo.get(k), 120) for k in ("departamento", "empresa") if isinstance(cuerpo.get(k), str)}
        if not cambios:
            return {"ok": False, "mensaje": "No hay nada que cambiar."}
        with self.cerrojo:
            n = 0
            for e in emails:
                p = self.datos["personas"].get(str(e).lower())
                if p:
                    p.update(cambios)
                    n += 1
            if not n:
                return {"ok": False, "mensaje": "Marca primero a alguien de la lista."}
            self.guardar()
        donde = cambios.get("departamento", cambios.get("empresa"))
        return {"ok": True, "mensaje": "%d persona(s) %s." % (n, "pasan a «%s»" % donde if donde else "quedan sin grupo")}

    def borrar_personas(self, emails, de_envios=False):
        """de_envios: quitarlas también de los envíos ya hechos, con sus respuestas."""
        with self.cerrojo:
            if emails == "todas":
                n = len(self.datos["personas"])
                self.datos["personas"] = {}
                self.guardar()
                return {"ok": True, "mensaje": "%d persona(s) quitadas de la lista. Los envíos ya hechos no cambian." % n}
            fuera = {str(e).lower() for e in emails}
            n = sum(1 for e in fuera if self.datos["personas"].pop(e, None))
            quitados = respuestas = 0
            if de_envios:
                for envio in self.datos["envios"].values():
                    for token in [t for t, d in envio["destinatarios"].items() if d["email"] in fuera and not d.get("cola")]:
                        d = envio["destinatarios"].pop(token)
                        self.tokens.pop(token, None)
                        quitados += 1
                        respuestas += 1 if d.get("respondido") else 0
                for e in fuera:
                    self.datos["saga_enviados"].pop(e, None)
            self.guardar()
        if not de_envios:
            return {"ok": True, "mensaje": "%d persona(s) quitadas de la lista. Los envíos ya hechos no cambian." % n}
        log("Personas quitadas de la lista y de los envíos:", ", ".join(sorted(fuera)))
        return {"ok": True, "mensaje": "%d quitada(s) de la lista y %d ficha(s) quitada(s) de los envíos%s." % (
            n, quitados, ", con %d respuesta(s) borrada(s)" % respuestas if respuestas else "")}

    def fusionar_personas(self, conservar, quitar):
        """Una misma persona con varios correos: deja uno y le pasa lo que tuvieran los demás.
        En cada envío se queda con una sola ficha, la que tenga respuesta (y, entre dos respondidas, la mejor nota)."""
        conservar = str(conservar or "").lower()
        quitar = {str(e).lower() for e in (quitar if isinstance(quitar, list) else [])} - {conservar}
        with self.cerrojo:
            buena = self.datos["personas"].get(conservar)
            if not buena or not quitar:
                return {"ok": False, "mensaje": "Elige el correo que se conserva y al menos otro que se fusiona con él."}
            movidos = descartados = 0
            for envio in self.datos["envios"].values():
                suyos = [(t, d) for t, d in envio["destinatarios"].items() if d["email"] == conservar or d["email"] in quitar]
                if not suyos:
                    continue
                if any(d.get("cola") or d.get("cert_cola") for _, d in suyos):
                    return {"ok": False, "mensaje": "Hay correos enviándose a esta persona. Espera a que terminen y vuelve a intentarlo."}

                def valor(par):
                    d = par[1]
                    return (1 if d.get("respondido") else 0, d.get("nota") if d.get("nota") is not None else -1,
                            1 if d["email"] == conservar else 0)
                mejor = max(suyos, key=valor)
                for token, d in suyos:
                    if token != mejor[0]:
                        del envio["destinatarios"][token]
                        self.tokens.pop(token, None)
                        descartados += 1
                if mejor[1]["email"] != conservar:
                    movidos += 1
                mejor[1].update(email=conservar, nombre=buena["nombre"], departamento=buena.get("departamento", ""),
                                empresa=buena.get("empresa", ""))
            for e in quitar:
                self.datos["personas"].pop(e, None)
                viejo = self.datos["saga_enviados"].pop(e, None)
                if viejo and conservar not in self.datos["saga_enviados"]:
                    self.datos["saga_enviados"][conservar] = viejo
            self.guardar()
        log("Personas fusionadas en", conservar, "-", ", ".join(sorted(quitar)))
        return {"ok": True, "mensaje": "Fusionado en %s: %d correo(s) quitado(s) de la lista%s%s." % (
            conservar, len(quitar), ", %d envío(s) pasado(s) a su nombre" % movidos if movidos else "",
            ", %d ficha(s) repetida(s) eliminada(s)" % descartados if descartados else "")}

    def descartar_duplicado(self, emails):
        """Recuerda que varios correos NO son la misma persona, para no volver a proponerlos."""
        clave = "|".join(sorted({str(e).lower() for e in (emails if isinstance(emails, list) else [])}))
        if "|" not in clave:
            return {"ok": False, "mensaje": "No hay nada que descartar."}
        with self.cerrojo:
            lista = self.datos.setdefault("no_duplicados", [])
            if clave not in lista:
                lista.append(clave)
            self.guardar()
        return {"ok": True, "mensaje": "Anotado: no se volverán a proponer como la misma persona."}

    def crear_envio(self, cuerpo, host):
        with self.cerrojo:
            c = self.datos["cuestionarios"].get(str(cuerpo.get("cuestionario") or ""))
            if not c:
                return {"ok": False, "mensaje": "Elige un cuestionario."}
            emails = cuerpo.get("emails") if isinstance(cuerpo.get("emails"), list) else []
            personas = [self.datos["personas"][e] for e in dict.fromkeys(str(x).lower() for x in emails)
                        if e in self.datos["personas"]]
            if not personas:
                return {"ok": False, "mensaje": "No hay destinatarios seleccionados."}
            if not (self.demo or smtp_config()["configurado"]):
                return {"ok": False, "mensaje": "El correo no está configurado en el servidor (SMTP_SERVIDOR y SMTP_REMITENTE)."}
            limite = str(cuerpo.get("limite") or "")[:10]
            if limite:
                try:
                    if date.fromisoformat(limite) < date.today():
                        return {"ok": False, "mensaje": "La fecha límite ya ha pasado."}
                except ValueError:
                    return {"ok": False, "mensaje": "La fecha límite no es válida."}
            url_base = (self.cfg.get("url_base") or "").strip() or "http://" + host
            if not re.match(r"^https?://[^\s/]+", url_base):
                return {"ok": False, "mensaje": "url_base de config.json no es una dirección válida."}
            eid = secrets.token_hex(4)
            envio = {
                "id": eid, "creado": ahora(), "estado": "activo", "url_base": url_base, "limite": limite,
                "titulo": una_linea(cuerpo.get("titulo"), 160) or c["titulo"],
                "asunto": una_linea(cuerpo.get("asunto"), 180) or "Cuestionario de ciberseguridad: " + c["titulo"],
                "mensaje": texto(cuerpo.get("mensaje"), 2000),
                # Asunto de los reenvíos a quien no ha respondido. Vacío: «Recordatorio: » + el asunto.
                "asunto_recordatorio": una_linea(cuerpo.get("asunto_recordatorio"), 180),
                # Enviar el certificado sin intervención a quien apruebe.
                "cert_auto": bool(cuerpo.get("cert_auto")) and c["tipo"] == "evaluacion",
                "cuestionario": copy.deepcopy(c), "destinatarios": {},
            }
            for p in personas:
                token = secrets.token_urlsafe(18)
                envio["destinatarios"][token] = dict(p, enviado=None, error="", cola=False, recordatorios=0,
                                                     abierto=None, respondido=None, respuestas=None, nota=None)
                self.tokens[token] = eid
            self.datos["envios"][eid] = envio
            n = self.encolar(eid, list(envio["destinatarios"]))
        log("Envío creado:", envio["titulo"], "-", n, "destinatarios")
        return {"ok": True, "mensaje": "Envío creado. %s." % frase_envio(n), "id": eid}

    def repetir_envios(self, grupos, host, juntar=False):
        """Crea un envío nuevo, copia de otro, para las personas indicadas: quien no aprobó o no respondió
        y ya no puede hacerlo con su enlace. grupos: [{"envio": id del envío de origen, "emails": [...]}].
        Con juntar, se añaden al envío de nuevo intento de ese cuestionario creado hoy, si sigue abierto,
        para no llenar la lista de envíos cuando se va persona a persona."""
        if not isinstance(grupos, list) or not grupos:
            return {"ok": False, "mensaje": "No hay a quién hacer un envío nuevo."}
        with self.cerrojo:
            if not (self.demo or smtp_config()["configurado"]):
                return {"ok": False, "mensaje": "El correo no está configurado en el servidor (SMTP_SERVIDOR y SMTP_REMITENTE)."}
            url_base = (self.cfg.get("url_base") or "").strip() or "http://" + host
            creados, personas_total, sumados = [], 0, 0
            for g in grupos[:50]:
                origen = self.datos["envios"].get(str((g or {}).get("envio") or ""))
                if not origen:
                    continue
                pedidos = {str(x).lower() for x in (g.get("emails") if isinstance(g.get("emails"), list) else [])}
                gente = {}
                for d in origen["destinatarios"].values():
                    if d["email"] in pedidos:
                        actual = self.datos["personas"].get(d["email"]) or {}
                        gente[d["email"]] = {"email": d["email"], "nombre": actual.get("nombre") or d.get("nombre", ""),
                                             "departamento": actual.get("departamento") or d.get("departamento", ""),
                                             "empresa": actual.get("empresa") or d.get("empresa", "")}
                if not gente:
                    continue
                destino = None
                if juntar:
                    clave = origen["cuestionario"].get("id") or origen["cuestionario"].get("titulo")
                    for e in self.datos["envios"].values():
                        if (e.get("repite") and not self.cerrado(e) and e["creado"][:10] == ahora()[:10]
                                and (e["cuestionario"].get("id") or e["cuestionario"].get("titulo")) == clave):
                            destino = e
                            break
                if destino:
                    ya = {d["email"] for d in destino["destinatarios"].values()}
                    nuevos = []
                    for p in gente.values():
                        if p["email"] in ya:
                            continue
                        token = secrets.token_urlsafe(18)
                        destino["destinatarios"][token] = dict(p, enviado=None, error="", cola=False, recordatorios=0,
                                                               abierto=None, respondido=None, respuestas=None, nota=None)
                        self.tokens[token] = destino["id"]
                        nuevos.append(token)
                    if nuevos:
                        self.encolar(destino["id"], nuevos)
                        sumados += len(nuevos)
                        personas_total += len(nuevos)
                    continue
                base = re.sub(r" · nuevo intento( \d+)?$", "", origen["titulo"])
                previos = sum(1 for e in self.datos["envios"].values() if e["titulo"].startswith(base + " · nuevo intento"))
                eid = secrets.token_hex(4)
                envio = {"id": eid, "creado": ahora(), "estado": "activo", "url_base": url_base, "limite": "",
                         "titulo": (base + " · nuevo intento" + (" %d" % (previos + 1) if previos else ""))[:160],
                         "asunto": origen["asunto"], "mensaje": origen.get("mensaje", ""),
                         "asunto_recordatorio": origen.get("asunto_recordatorio", ""),
                         "cert_auto": bool(origen.get("cert_auto")), "repite": origen["id"],
                         "cuestionario": copy.deepcopy(origen["cuestionario"]), "destinatarios": {}}
                for p in gente.values():
                    token = secrets.token_urlsafe(18)
                    envio["destinatarios"][token] = dict(p, enviado=None, error="", cola=False, recordatorios=0,
                                                         abierto=None, respondido=None, respuestas=None, nota=None)
                    self.tokens[token] = eid
                self.datos["envios"][eid] = envio
                self.encolar(eid, list(envio["destinatarios"]))
                creados.append(envio["titulo"])
                personas_total += len(gente)
        if not creados and not sumados:
            return {"ok": False, "mensaje": "No hay a quién hacer un envío nuevo: ya tiene un intento abierto de hoy." if juntar else "No hay a quién hacer un envío nuevo."}
        if not creados:
            self.guardar()
            return {"ok": True, "mensaje": "Añadido al envío de nuevo intento de hoy. %s." % frase_envio(personas_total)}
        log("Envíos nuevos por repetición:", "; ".join(creados))
        return {"ok": True, "mensaje": "%s. %s." % ("Creado 1 envío nuevo" if len(creados) == 1 else "Creados %d envíos nuevos" % len(creados),
                                                   frase_envio(personas_total))}

    def reenviar(self, eid, a):
        """a: 'pendientes' (sin enviar o con error), 'sin_responder' (recordatorio) o lista de ids."""
        with self.cerrojo:
            envio = self.datos["envios"].get(eid)
            if not envio:
                return {"ok": False, "mensaje": "Ese envío ya no existe."}
            if self.cerrado(envio):
                return {"ok": False, "mensaje": "El envío está cerrado. Reábrelo o amplía la fecha límite antes de enviar."}
            if not (self.demo or smtp_config()["configurado"]):
                return {"ok": False, "mensaje": "El correo no está configurado en el servidor."}
            elegidos = []
            for token, d in envio["destinatarios"].items():
                if d.get("respondido"):
                    continue
                if a == "pendientes":
                    if not d.get("enviado"):
                        elegidos.append(token)
                elif a == "sin_responder":
                    if d.get("enviado"):
                        elegidos.append(token)
                elif isinstance(a, list) and id_destinatario(token) in a:
                    elegidos.append(token)
            n = self.encolar(eid, elegidos)
        if not n:
            return {"ok": False, "mensaje": "No hay nadie a quien enviar."}
        return {"ok": True, "mensaje": frase_envio(n) + "."}

    def cambiar_envio(self, eid, cuerpo):
        with self.cerrojo:
            envio = self.datos["envios"].get(eid)
            if not envio:
                return {"ok": False, "mensaje": "Ese envío ya no existe."}
            accion = cuerpo.get("accion")
            if accion == "cerrar":
                envio["estado"] = "cerrado"
                mensaje = "Envío cerrado: ya no admite respuestas."
            elif accion == "abrir":
                envio["estado"] = "activo"
                mensaje = "Envío reabierto."
                if envio.get("limite") and date.today().isoformat() > envio["limite"]:
                    envio["limite"] = ""
                    mensaje = "Envío reabierto y sin fecha límite."
            elif accion == "limite":
                limite = str(cuerpo.get("limite") or "")[:10]
                if limite:
                    try:
                        date.fromisoformat(limite)
                    except ValueError:
                        return {"ok": False, "mensaje": "La fecha no es válida."}
                envio["limite"] = limite
                mensaje = "Fecha límite cambiada." if limite else "Fecha límite quitada."
            elif accion == "cert_auto":
                envio["cert_auto"] = bool(cuerpo.get("valor")) and envio["cuestionario"]["tipo"] == "evaluacion"
                mensaje = "Desde ahora el certificado se envía solo a quien apruebe." if envio["cert_auto"] else \
                    "El certificado ya no se envía automáticamente."
            elif accion == "asunto_recordatorio":
                envio["asunto_recordatorio"] = una_linea(cuerpo.get("asunto_recordatorio"), 180)
                mensaje = "Asunto del recordatorio guardado." if envio["asunto_recordatorio"] else \
                    "Asunto del recordatorio quitado: se usará «Recordatorio: » y el asunto original."
            elif accion == "borrar":
                for token in envio["destinatarios"]:
                    self.tokens.pop(token, None)
                del self.datos["envios"][eid]
                mensaje = "Envío borrado con todas sus respuestas."
            else:
                return {"ok": False, "mensaje": "Acción desconocida."}
            self.guardar()
        log("Envío", eid, "-", mensaje)
        return {"ok": True, "mensaje": mensaje}

    def correo_de_prueba(self, para, host):
        para = una_linea(para, 254).lower()
        if not RE_EMAIL.match(para):
            return {"ok": False, "mensaje": "Escribe una dirección de correo válida."}
        if self.demo:
            return {"ok": True, "mensaje": "Modo de datos simulados: no se envía correo."}
        url_base = (self.cfg.get("url_base") or "").strip() or "http://" + host
        envio = {"url_base": url_base, "asunto": "Cuestionario de ciberseguridad", "limite": "",
                 "mensaje": "Este es un correo de prueba del panel de cuestionarios. El botón abre un cuestionario de muestra: puedes responderlo para ver cómo queda, y las respuestas no se guardan.",
                 "cuestionario": {"titulo": "Cuestionario de prueba", "preguntas": [0, 0, 0]}}
        try:
            msg = montar_correo(self.cfg, envio, {"email": para, "nombre": ""}, "prueba", prueba=True)
            s = conectar_smtp()
            try:
                s.send_message(msg)
            finally:
                try:
                    s.quit()
                except Exception:
                    pass
        except Exception as e:
            log("AVISO: correo de prueba fallido -", repr(e))
            return {"ok": False, "mensaje": explicar_error_smtp(e)}
        return {"ok": True, "mensaje": "Correo de prueba enviado a %s." % para}

    # ---- formulario público

    def muestra(self):
        """Cuestionario para el enlace del correo de prueba: el más reciente o el primer ejemplo."""
        with self.cerrojo:
            propios = sorted(self.datos["cuestionarios"].values(), key=lambda x: x.get("modificado", ""), reverse=True)
            if propios:
                return copy.deepcopy(propios[0])
        try:
            c, error = limpiar_cuestionario(json.loads(ARCHIVO_EJEMPLOS.read_text(encoding="utf-8"))[0], self.cfg)
            return None if error else c
        except (OSError, ValueError, IndexError):
            return None

    def formulario(self, token, marcar_abierto=True):
        if token == "prueba":
            c = self.muestra()
            if not c:
                return None
            for n, p in enumerate(c["preguntas"]):
                p["id"] = "m%d" % n
            return {"ok": True, "estado": "abierto", "prueba": True, "organizacion": self.cfg.get("organizacion", ""),
                    "nombre": "ti (enlace de prueba: las respuestas no se guardan)", "limite": "",
                    "lema": self.cfg.get("lema", ""), "contacto": self.cfg.get("contacto", ""),
                    "firma": self.cfg.get("firma", ""), "cuestionario": para_responder(c)}
        with self.cerrojo:
            envio = self.datos["envios"].get(self.tokens.get(token, ""))
            d = envio["destinatarios"].get(token) if envio else None
            if not d:
                return None
            if marcar_abierto and not d.get("abierto"):
                d["abierto"] = ahora()
                self.guardar()
            r = {"ok": True, "organizacion": self.cfg.get("organizacion", ""), "nombre": d.get("nombre", ""),
                 "limite": envio.get("limite", ""), "lema": self.cfg.get("lema", ""),
                 "contacto": self.cfg.get("contacto", ""), "firma": self.cfg.get("firma", ""),
                 "cuestionario": para_responder(envio["cuestionario"])}
            if d.get("respondido"):
                r["estado"] = "respondido"
                r["resultado"] = resultado_para_persona(envio["cuestionario"], d)
            elif self.cerrado(envio):
                r["estado"] = "cerrado"
                del r["cuestionario"]
            else:
                r["estado"] = "abierto"
            return r

    def responder(self, token, respuestas):
        if token == "prueba":   # se corrige para enseñar el resultado, pero no se guarda nada
            c = self.muestra()
            if not c:
                return 404, {"ok": False, "mensaje": "Este enlace no es válido."}
            for n, p in enumerate(c["preguntas"]):
                p["id"] = "m%d" % n
            limpias, aciertos, puntuables, faltan = corregir(c, respuestas)
            if faltan:
                return 400, {"ok": False, "faltan": faltan, "mensaje": "Falta responder: %s." % ", ".join(map(str, faltan))}
            d = {"respondido": ahora(), "respuestas": limpias, "aciertos": aciertos, "puntuables": puntuables,
                 "nota": round(100.0 * aciertos / puntuables, 1) if puntuables else None}
            return 200, {"ok": True, "resultado": resultado_para_persona(c, d)}
        with self.cerrojo:
            envio = self.datos["envios"].get(self.tokens.get(token, ""))
            d = envio["destinatarios"].get(token) if envio else None
            if not d:
                return 404, {"ok": False, "mensaje": "Este enlace no es válido."}
            if d.get("respondido"):
                return 409, {"ok": False, "mensaje": "Este cuestionario ya estaba respondido."}
            if self.cerrado(envio):
                return 403, {"ok": False, "mensaje": "El plazo para responder ha terminado."}
            c = envio["cuestionario"]
            limpias, aciertos, puntuables, faltan = corregir(c, respuestas)
            if faltan:
                return 400, {"ok": False, "faltan": faltan,
                             "mensaje": "Falta responder: pregunta%s %s." % ("s" if len(faltan) > 1 else "",
                                                                             ", ".join(map(str, faltan)))}
            d["respuestas"], d["respondido"] = limpias, ahora()
            if not d.get("abierto"):
                d["abierto"] = d["respondido"]
            if c["tipo"] == "evaluacion":
                d["aciertos"], d["puntuables"] = aciertos, puntuables
                d["nota"] = round(100.0 * aciertos / puntuables, 1) if puntuables else None
            if envio.get("cert_auto") and self.aprobado(envio, d) and (self.demo or smtp_config()["configurado"]):
                self.encolar_cert(envio["id"], [token])
                if self.saga_de(d["email"])["completa"] and not (self.datos["saga_enviados"].get(d["email"]) or {}).get("enviado"):
                    self.encolar_cert(envio["id"], [token], "saga")
            self.guardar()
            return 200, {"ok": True, "resultado": resultado_para_persona(c, d)}


# ----------------------------------------------------------------------- demo

def datos_demo(cfg):
    azar = random.Random(7)
    datos = {"cuestionarios": {}, "personas": {}, "envios": {}}
    try:
        ejemplos = json.loads(ARCHIVO_EJEMPLOS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        ejemplos = []
    hace = lambda dias, h=9: (datetime.now() - timedelta(days=dias)).replace(hour=h, minute=azar.randint(0, 59), second=0).isoformat(timespec="seconds")
    for bruto in ejemplos:
        c, error = limpiar_cuestionario(bruto, cfg)
        if not error:
            c.update({"id": secrets.token_hex(4), "creado": hace(40), "modificado": hace(40)})
            datos["cuestionarios"][c["id"]] = c
    nombres = ["Lucía", "Carlos", "Marta", "Javier", "Elena", "Pablo", "Sara", "Andrés", "Nuria", "Vicente", "Amparo",
               "Sergio", "Rosa", "David", "Carmen", "Jordi", "Laura", "Raúl", "Inés", "Óscar", "Paula", "Héctor"]
    apellidos = ["García", "Martínez", "Ferrer", "Navarro", "Gil", "Bou", "Monfort", "Ibáñez", "Peris", "Tena", "Vidal",
                 "Roca", "Soler", "Beltrán", "Climent", "Fabregat", "Adell", "Porcar"]
    deps = [("Administración", 9), ("Comercial", 12), ("Producción", 16), ("Logística", 8), ("Calidad", 6),
            ("Recursos Humanos", 4), ("Informática", 6), ("Dirección", 3)]
    empresas = ["Empresa A", "Empresa B"]
    for dep, n in deps:
        for _ in range(n):
            nombre = "%s %s %s" % (azar.choice(nombres), azar.choice(apellidos), azar.choice(apellidos))
            email = "%s@ejemplo.es" % normalizar(nombre).replace("_", ".")
            datos["personas"][email] = {"email": email, "nombre": nombre, "departamento": dep,
                                        "empresa": azar.choice(empresas)}
    acierto_dep = {"Informática": .92, "Dirección": .6, "Producción": .58, "Logística": .62, "Comercial": .7}
    todos = list(datos["cuestionarios"].values())
    for i, dias, mes in ((0, 34, "octubre"), (1, 21, "noviembre"), (2, 6, "diciembre")):
        if i >= len(todos):
            break
        c, vigente = todos[i], dias < 10
        eid = secrets.token_hex(4)
        envio = {"id": eid, "creado": hace(dias, 8), "estado": "activo", "url_base": "http://localhost:8092",
                 "limite": (date.today() + timedelta(days=10 if vigente else 14 - dias)).isoformat(),
                 "titulo": c["titulo"] + " · " + mes,
                 "asunto": "Cuestionario de ciberseguridad: " + c["titulo"],
                 "mensaje": "Te pedimos unos minutos para responder a este cuestionario.",
                 "cuestionario": copy.deepcopy(c), "destinatarios": {}}
        for p in datos["personas"].values():
            token = secrets.token_urlsafe(18)
            d = dict(p, enviado=hace(dias, 8), error="", cola=False, recordatorios=0, abierto=None,
                     respondido=None, respuestas=None, nota=None)
            if azar.random() < .03:
                d.update(enviado=None, error="El servidor de correo rechaza esta dirección.")
            elif azar.random() < (.52 if vigente else .78):
                cuando = hace(azar.randint(max(0, dias - 9), dias - 1) if dias > 1 else 0, azar.randint(8, 17))
                prob = acierto_dep.get(p["departamento"], .68)
                resp = {}
                for q in c["preguntas"]:
                    if q["tipo"] == "unica":
                        if c["tipo"] == "evaluacion" and azar.random() < prob:
                            resp[q["id"]] = q["correctas"][0]
                        else:
                            resp[q["id"]] = azar.randrange(len(q["opciones"]))
                    elif q["tipo"] == "multiple":
                        if c["tipo"] == "evaluacion" and azar.random() < prob - .1:
                            resp[q["id"]] = list(q["correctas"])
                        else:
                            resp[q["id"]] = sorted(azar.sample(range(len(q["opciones"])), azar.randint(1, len(q["opciones"]) - 1)))
                    elif q["tipo"] == "escala":
                        resp[q["id"]] = azar.choice([2, 3, 3, 4, 4, 4, 5, 5])
                    else:
                        resp[q["id"]] = azar.choice(["", "", "", "Más ejemplos reales de correos falsos.",
                                                     "Formación corta y práctica.", "Saber a quién avisar fuera de horario."])
                limpias, aciertos, puntuables, _ = corregir(c, resp)
                d.update(abierto=cuando, respondido=cuando, respuestas=limpias)
                if c["tipo"] == "evaluacion":
                    d.update(aciertos=aciertos, puntuables=puntuables, nota=round(100.0 * aciertos / puntuables, 1))
                if azar.random() < .25:
                    d.update(recordatorios=1, ultimo_recordatorio=hace(max(1, dias - 5), 8))
            else:
                if azar.random() < .35:
                    d["abierto"] = hace(max(0, dias - 2), 10)
                if azar.random() < .6 and not vigente:
                    d.update(recordatorios=1, ultimo_recordatorio=hace(dias - 5, 8))
            envio["destinatarios"][token] = d
        datos["envios"][eid] = envio
    # Nuevos intentos de la primera evaluación para quien no la aprobó o no la respondió.
    primero = next((e for e in sorted(datos["envios"].values(), key=lambda e: e["creado"])
                    if e["cuestionario"]["tipo"] == "evaluacion"), None)
    for dias, etiqueta in ((12, "segundo intento"), (4, "tercer intento")):
        if not primero:
            break
        c, hechos = primero["cuestionario"], [e for e in datos["envios"].values() if e["cuestionario"]["id"] == primero["cuestionario"]["id"]]
        aprobados = {d["email"] for e in hechos for d in e["destinatarios"].values()
                     if d.get("respondido") and (d.get("nota") or 0) >= c["aprobado"]}
        faltan = [p for p in datos["personas"].values() if p["email"] not in aprobados]
        if not faltan:
            break
        eid = secrets.token_hex(4)
        envio = {"id": eid, "creado": hace(dias, 8), "estado": "activo", "url_base": primero["url_base"],
                 "limite": (date.today() + timedelta(days=dias + 3 if dias < 6 else 3 - dias)).isoformat(),
                 "titulo": c["titulo"] + " · " + etiqueta, "asunto": primero["asunto"], "mensaje": primero["mensaje"],
                 "repite": primero["id"], "cuestionario": copy.deepcopy(c), "destinatarios": {}}
        for p in faltan:
            d = dict(p, enviado=hace(dias, 8), error="", cola=False, recordatorios=0, abierto=None,
                     respondido=None, respuestas=None, nota=None)
            if azar.random() < .62:
                cuando = hace(azar.randint(max(0, dias - 3), dias - 1), azar.randint(8, 17))
                resp = {}
                for q in c["preguntas"]:
                    if q["tipo"] == "unica":
                        resp[q["id"]] = q["correctas"][0] if azar.random() < .8 else azar.randrange(len(q["opciones"]))
                    elif q["tipo"] == "multiple":
                        resp[q["id"]] = list(q["correctas"]) if azar.random() < .7 else [0]
                limpias, aciertos, puntuables, _ = corregir(c, resp)
                d.update(abierto=cuando, respondido=cuando, respuestas=limpias, aciertos=aciertos,
                         puntuables=puntuables, nota=round(100.0 * aciertos / puntuables, 1))
            elif azar.random() < .5:
                d.update(recordatorios=azar.randint(1, 2), ultimo_recordatorio=hace(max(0, dias - 2), 8))
            envio["destinatarios"][secrets.token_urlsafe(18)] = d
        datos["envios"][eid] = envio
    return datos


# ------------------------------------------------------------------ servidor

def crear_manejador(estado):
    usuario = os.environ.get("DASH_USUARIO", "")
    clave = os.environ.get("DASH_CLAVE", "")
    esperado = base64.b64encode(("%s:%s" % (usuario, clave)).encode()).decode() if usuario and clave else None

    sesiones, fallos, cerrojo_admin = {}, {}, threading.Lock()

    class Manejador(BaseHTTPRequestHandler):
        server_version = "dashboard-cuestionarios"

        def log_message(self, formato, *args):
            pass

        def autorizado(self):
            if not esperado:
                return True
            cabecera = self.headers.get("Authorization", "")
            return cabecera.startswith("Basic ") and hmac.compare_digest(cabecera[6:].strip(), esperado)

        def responder(self, codigo, cuerpo, tipo, extra=None):
            self.send_response(codigo)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(cuerpo)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(cuerpo)

        def json_(self, codigo, objeto, extra=None):
            cuerpo = json.dumps(objeto, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            extra = dict(extra or {})
            if len(cuerpo) > 2000 and "gzip" in self.headers.get("Accept-Encoding", ""):
                cuerpo = gzip.compress(cuerpo, 5)
                extra["Content-Encoding"] = "gzip"
            self.responder(codigo, cuerpo, "application/json; charset=utf-8", extra)

        def fichero(self, ruta, tipo, extra=None):
            try:
                return self.responder(200, ruta.read_bytes(), tipo, extra)
            except OSError:
                return self.responder(500, ("Falta %s" % ruta.name).encode(), "text/plain; charset=utf-8")

        def es_admin(self):
            """Sesión de administrador válida, por la cookie que se da al entrar."""
            if estado.demo:
                return True
            galleta = SimpleCookie()
            try:
                galleta.load(self.headers.get("Cookie", ""))
            except Exception:
                return False
            ficha = galleta.get("cuest_admin")
            with cerrojo_admin:
                caduca = sesiones.get(ficha.value) if ficha else None
                if caduca and caduca > time.time():
                    return True
                if ficha:
                    sesiones.pop(ficha.value, None)
            return False

        def puede_ver(self):
            """Con usuario y contraseña del panel, basta con eso. Si solo hay contraseña de
            administrador, los resultados se ven únicamente tras entrar como administrador."""
            if estado.demo or esperado:
                return True
            return self.es_admin() if clave_admin() else True

        def anfitrion(self):
            return una_linea(self.headers.get("Host", ""), 120) or "%s:%s" % self.server.server_address[:2]

        def do_GET(self):
            ruta = urllib.parse.urlparse(self.path).path
            if ruta == "/api/salud":
                return self.responder(200, b'{"ok":true}', "application/json")
            if ruta == "/favicon.ico":
                return self.responder(204, b"", "image/x-icon")
            if ruta in LOGOS:
                return self.fichero(LOGOS[ruta], "image/png", {"Cache-Control": "public, max-age=86400"})
            # Formulario: lo abre cualquier persona con su enlace personal, sin contraseña.
            if ruta.startswith("/c/"):
                return self.fichero(ARCHIVO_FORMULARIO, "text/html; charset=utf-8")
            if ruta.startswith("/api/c/"):
                r = estado.formulario(ruta[7:], marcar_abierto=self.command == "GET")
                if not r:
                    time.sleep(0.4)
                    return self.json_(404, {"ok": False, "mensaje": "Este enlace no es válido."})
                return self.json_(200, r)
            # Certificado: lo abre cada persona con su enlace personal.
            if ruta.startswith("/cert/") and ruta.endswith(".pdf"):
                resto = ruta[6:-4]
                saga = resto.endswith("/saga")
                pdf = estado.certificado_publico(resto[:-5] if saga else resto, saga)
                if not pdf:
                    time.sleep(0.4)
                    return self.responder(404, "No hay ningún certificado en esta dirección.".encode(), "text/plain; charset=utf-8")
                return self.responder(200, pdf, "application/pdf", {"Content-Disposition": 'inline; filename="certificado.pdf"'})
            if ruta.startswith("/v/"):
                v = estado.verificar(ruta[3:])
                if not v:
                    time.sleep(0.4)
                cuerpo = ("<h1>Certificado válido</h1><p><b>%s</b></p><p>%s</p><p>Nota: %s sobre 100 · %s</p>" % (
                    escape(v["nombre"]), escape(v["titulo"]), certificado.nota_texto(v["nota"]), certificado.fecha_larga(v["fecha"]))
                          ) if v else "<h1>Certificado no encontrado</h1><p>Comprueba el código de verificación.</p>"
                pagina = ('<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
                          '<meta name="robots" content="noindex"><title>Verificación de certificado</title>'
                          '<body style="font-family:Segoe UI,Arial,sans-serif;background:#F3F5F9;color:#172033;margin:0">'
                          '<div style="background:#1E2A44;border-bottom:4px solid #C49A2A;padding:14px 18px"><img src="/logo-oscuro.png" alt="" style="height:42px"></div>'
                          '<div style="max-width:560px;margin:28px auto;background:#fff;border:1px solid #D5DBE6;border-radius:8px;padding:24px">%s</div></body></html>' % cuerpo)
                return self.responder(200 if v else 404, pagina.encode("utf-8"), "text/html; charset=utf-8")
            if not self.autorizado():
                return self.responder(401, b"Acceso restringido", "text/plain; charset=utf-8",
                                      {"WWW-Authenticate": 'Basic realm="Cuestionarios"'})
            if ruta == "/api/cert.pdf":
                if not self.es_admin():
                    return self.responder(403, "Solo el administrador puede ver certificados.".encode(), "text/plain; charset=utf-8")
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                pdf = estado.certificado_admin(q.get("envio", [""])[0], q.get("id", [""])[0], q.get("saga", [""])[0] == "1")
                if not pdf:
                    return self.responder(404, "A esta persona no le corresponde ese certificado.".encode(), "text/plain; charset=utf-8")
                return self.responder(200, pdf, "application/pdf", {"Content-Disposition": 'inline; filename="certificado.pdf"'})
            if ruta in ("/", "/index.html"):
                return self.fichero(ARCHIVO_HTML, "text/html; charset=utf-8")
            if ruta == "/api/datos":
                if not self.puede_ver():
                    return self.json_(403, {"ok": False, "entrar": True,
                                            "mensaje": "Entra como administrador para ver los resultados."})
                return self.json_(200, estado.para_panel(self.es_admin()))
            return self.responder(404, b"No encontrado", "text/plain; charset=utf-8")

        do_HEAD = do_GET

        def do_POST(self):
            ruta = urllib.parse.urlparse(self.path).path
            # Solo JSON: un formulario de otra web no puede enviarlo sin permiso del navegador.
            if "application/json" not in self.headers.get("Content-Type", ""):
                return self.json_(415, {"ok": False, "mensaje": "Formato no admitido."})
            try:
                largo = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                largo = 0
            if largo <= 0 or largo > MAX_SUBIDA:
                return self.json_(413, {"ok": False, "mensaje": "El envío está vacío o supera los 4 MB."})
            try:
                cuerpo = json.loads(self.rfile.read(largo).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                cuerpo = None
            if not isinstance(cuerpo, dict):
                return self.json_(400, {"ok": False, "mensaje": "No se pudo leer el envío."})

            if ruta.startswith("/api/c/"):
                codigo, r = estado.responder(ruta[7:], cuerpo.get("respuestas"))
                return self.json_(codigo, r)

            if not self.autorizado():
                return self.json_(401, {"ok": False, "mensaje": "Acceso restringido."})

            if ruta == "/api/admin/salir":
                galleta = SimpleCookie()
                try:
                    galleta.load(self.headers.get("Cookie", ""))
                    with cerrojo_admin:
                        sesiones.pop(galleta["cuest_admin"].value, None)
                except Exception:
                    pass
                return self.json_(200, {"ok": True, "admin": False},
                                  {"Set-Cookie": "cuest_admin=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"})

            if ruta == "/api/admin/entrar":
                secreta = clave_admin()
                if estado.demo:
                    return self.json_(200, {"ok": True, "admin": True})
                if not secreta:
                    return self.json_(403, {"ok": False, "mensaje": "El modo administrador no está activado en el servidor: "
                                                                    "falta DASH_CLAVE_ADMIN en /etc/dashboard-cuestionarios.env."})
                ip, t = self.client_address[0], time.time()
                with cerrojo_admin:
                    recientes = [x for x in fallos.get(ip, []) if t - x < 600]
                    fallos[ip] = recientes
                if len(recientes) >= 5:
                    return self.json_(429, {"ok": False, "mensaje": "Demasiados intentos. Espera 10 minutos."})
                if not hmac.compare_digest(str(cuerpo.get("clave", "")).encode("utf-8"), secreta.encode("utf-8")):
                    with cerrojo_admin:
                        fallos.setdefault(ip, []).append(t)
                    time.sleep(1.5)  # frena los intentos de adivinar la contraseña
                    log("AVISO: contraseña de administrador incorrecta desde", ip)
                    return self.json_(403, {"ok": False, "mensaje": "La contraseña no es correcta."})
                ficha = secrets.token_urlsafe(32)
                with cerrojo_admin:
                    for x in [x for x, c in sesiones.items() if c <= t]:
                        del sesiones[x]
                    sesiones[ficha] = t + HORAS_SESION_ADMIN * 3600
                    fallos.pop(ip, None)
                log("Modo administrador: sesión abierta desde", ip)
                return self.json_(200, {"ok": True, "admin": True}, {
                    "Set-Cookie": "cuest_admin=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict" % (
                        ficha, HORAS_SESION_ADMIN * 3600)})

            if not self.es_admin():
                return self.json_(403, {"ok": False, "admin": False,
                                        "mensaje": "Solo el administrador puede hacer esto. Entra en el modo administrador."})
            try:
                if ruta == "/api/cuestionario/guardar":
                    res = estado.guardar_cuestionario(cuerpo.get("cuestionario"))
                elif ruta == "/api/cuestionario/borrar":
                    res = estado.borrar_cuestionario(str(cuerpo.get("id", "")))
                elif ruta == "/api/cuestionario/duplicar":
                    res = estado.duplicar_cuestionario(str(cuerpo.get("id", "")))
                elif ruta == "/api/cuestionario/ejemplos":
                    res = estado.cargar_ejemplos()
                elif ruta == "/api/personas/subir":
                    res = estado.subir_personas(str(cuerpo.get("csv", "")), bool(cuerpo.get("reemplazar")),
                                                str(cuerpo.get("departamento") or ""), str(cuerpo.get("empresa") or ""))
                elif ruta == "/api/personas/anadir":
                    res = estado.anadir_personas(cuerpo.get("correos"), cuerpo.get("nombre"),
                                                 cuerpo.get("departamento"), cuerpo.get("empresa"))
                elif ruta == "/api/personas/agrupar":
                    quien = cuerpo.get("emails")
                    res = estado.agrupar_personas(quien if isinstance(quien, list) else [], cuerpo)
                elif ruta == "/api/personas/borrar":
                    quien = cuerpo.get("emails")
                    res = estado.borrar_personas(quien if quien == "todas" or isinstance(quien, list) else [],
                                                 bool(cuerpo.get("de_envios")))
                elif ruta == "/api/personas/fusionar":
                    res = estado.fusionar_personas(cuerpo.get("conservar"), cuerpo.get("quitar"))
                elif ruta == "/api/personas/no_duplicado":
                    res = estado.descartar_duplicado(cuerpo.get("emails"))
                elif ruta == "/api/envio/crear":
                    res = estado.crear_envio(cuerpo, self.anfitrion())
                elif ruta == "/api/envio/repetir":
                    res = estado.repetir_envios(cuerpo.get("grupos"), self.anfitrion(), bool(cuerpo.get("juntar")))
                elif ruta == "/api/envio/reenviar":
                    res = estado.reenviar(str(cuerpo.get("id", "")), cuerpo.get("a"))
                elif ruta == "/api/envio/cambiar":
                    res = estado.cambiar_envio(str(cuerpo.get("id", "")), cuerpo)
                elif ruta == "/api/cert/enviar":
                    res = estado.enviar_certificados(str(cuerpo.get("id", "")), cuerpo.get("a"))
                elif ruta == "/api/cert/saga":
                    quien = cuerpo.get("emails")
                    res = estado.enviar_saga(quien if quien == "todos" else [str(x).lower() for x in quien] if isinstance(quien, list) else [])
                elif ruta == "/api/correo/prueba":
                    res = estado.correo_de_prueba(cuerpo.get("para", ""), self.anfitrion())
                else:
                    return self.json_(404, {"ok": False, "mensaje": "No encontrado."})
            except OSError as e:
                return self.json_(500, {"ok": False, "mensaje": "No se pudo guardar en el servidor: %s" % e})
            if res.get("ok") and ruta != "/api/correo/prueba":
                log(ruta, "-", res["mensaje"], "- administrador desde", self.client_address[0])
            return self.json_(200 if res.get("ok") else 400, res)

    return Manejador


def main():
    cfg = cargar_config()
    parser = argparse.ArgumentParser(description="Dashboard de cuestionarios de ciberseguridad")
    parser.add_argument("--puerto", type=int, default=int(cfg.get("puerto", 8092)))
    parser.add_argument("--escucha", default=cfg.get("escucha", "0.0.0.0"))
    parser.add_argument("--demo", action="store_true", help="datos simulados, sin disco ni correo")
    args = parser.parse_args()

    estado = Estado(cfg, args.demo or bool(cfg.get("demo")))
    servidor = ThreadingHTTPServer((args.escucha, args.puerto), crear_manejador(estado))
    log("Panel en http://%s:%s %s" % (args.escucha, args.puerto, "(MODO DEMO)" if estado.demo else ""))
    if not estado.demo:
        c = smtp_config()
        if not c["configurado"]:
            log("AVISO: correo sin configurar (SMTP_SERVIDOR y SMTP_REMITENTE). No se podrán hacer envíos.")
        if not clave_admin():
            log("AVISO: sin DASH_CLAVE_ADMIN no se pueden crear cuestionarios ni envíos.")
        if not (os.environ.get("DASH_USUARIO") and os.environ.get("DASH_CLAVE")) and not clave_admin():
            log("AVISO: sin contraseñas, cualquiera en la red ve los resultados.")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        servidor.server_close()


if __name__ == "__main__":
    sys.exit(main())
