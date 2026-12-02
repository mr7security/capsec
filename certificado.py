"""
Certificados en PDF, solo con la librería estándar.

Genera una página A4 apaisada con el logo, el nombre de la persona, lo que ha
superado, la nota, la fecha y un código de verificación. No depende de ningún
paquete externo: escribe el PDF a mano con las fuentes estándar (Helvetica).
"""

import struct
import unicodedata
import zlib

ANCHO, ALTO = 841.89, 595.28          # A4 apaisado, en puntos
MARINO = (0.118, 0.165, 0.267)        # #1E2A44
ORO = (0.769, 0.604, 0.165)           # #C49A2A
GRIS = (0.302, 0.357, 0.463)          # #4D5B76
TINTA = (0.090, 0.125, 0.200)         # #172033

# Anchos de Helvetica y Helvetica-Bold (milésimas de em) para los caracteres 32 a 126.
_H = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556,
      556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667,
      556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556,
      556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722,
      500, 500, 500, 334, 260, 334, 584]
_HB = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556,
       556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722,
       611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556,
       611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778,
       556, 556, 500, 389, 280, 389, 584]
_OTROS = {"«": 556, "»": 556, "·": 278, "º": 365, "ª": 370, "¿": 611, "¡": 333, "–": 556, "—": 1000, "€": 556,
          "’": 222, "‘": 222, "“": 333, "”": 333, "…": 1000, "°": 400}
MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre",
         "noviembre", "diciembre"]


def _limpio(texto):
    """Deja solo lo que la fuente del PDF sabe dibujar (Windows-1252)."""
    salida = []
    for c in str(texto or ""):
        try:
            c.encode("cp1252")
            salida.append(c)
        except UnicodeEncodeError:
            base = unicodedata.normalize("NFKD", c).encode("ascii", "ignore").decode()
            salida.append(base or "?")
    return "".join(salida)


def _ancho(texto, cuerpo, negrita=False, espaciado=0.0):
    tabla = _HB if negrita else _H
    total = 0
    for c in texto:
        n = ord(c)
        if 32 <= n <= 126:
            total += tabla[n - 32]
        elif c in _OTROS:
            total += _OTROS[c]
        else:
            base = unicodedata.normalize("NFD", c)[0]
            total += tabla[ord(base) - 32] if 32 <= ord(base) <= 126 else 556
    return total * cuerpo / 1000.0 + espaciado * len(texto)


def _cadena(texto):
    b = texto.encode("cp1252", "replace")
    return b"(" + b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"


def _partir(texto, cuerpo, negrita, ancho_max):
    """Parte un texto en líneas que quepan en ancho_max."""
    lineas, actual = [], ""
    for palabra in texto.split():
        prueba = (actual + " " + palabra).strip()
        if actual and _ancho(prueba, cuerpo, negrita) > ancho_max:
            lineas.append(actual)
            actual = palabra
        else:
            actual = prueba
    if actual:
        lineas.append(actual)
    return lineas


def _leer_png(datos):
    """PNG de 8 bits RGB o RGBA sin entrelazar -> (ancho, alto, rgb comprimido, alfa comprimido o None)."""
    if datos[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("no es un PNG")
    pos, idat, cab = 8, [], None
    while pos < len(datos):
        largo, tipo = struct.unpack(">I4s", datos[pos:pos + 8])
        cuerpo = datos[pos + 8:pos + 8 + largo]
        if tipo == b"IHDR":
            cab = struct.unpack(">IIBBBBB", cuerpo)
        elif tipo == b"IDAT":
            idat.append(cuerpo)
        pos += 12 + largo
    ancho, alto, bits, color, _, _, entrelazado = cab
    if bits != 8 or color not in (2, 6) or entrelazado:
        raise ValueError("formato de PNG no admitido")
    canales = 4 if color == 6 else 3
    bruto, paso = zlib.decompress(b"".join(idat)), ancho * canales
    previa, filas, p = bytearray(paso), [], 0
    for _ in range(alto):
        filtro, fila = bruto[p], bytearray(bruto[p + 1:p + 1 + paso])
        p += 1 + paso
        if filtro == 1:
            for i in range(canales, paso):
                fila[i] = (fila[i] + fila[i - canales]) & 255
        elif filtro == 2:
            for i in range(paso):
                fila[i] = (fila[i] + previa[i]) & 255
        elif filtro == 3:
            for i in range(paso):
                izq = fila[i - canales] if i >= canales else 0
                fila[i] = (fila[i] + ((izq + previa[i]) >> 1)) & 255
        elif filtro == 4:
            for i in range(paso):
                a = fila[i - canales] if i >= canales else 0
                b = previa[i]
                c = previa[i - canales] if i >= canales else 0
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                fila[i] = (fila[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        filas.append(fila)
        previa = fila
    todo = b"".join(bytes(f) for f in filas)
    if canales == 3:
        return ancho, alto, zlib.compress(todo, 9), None
    rgb = bytearray(ancho * alto * 3)
    rgb[0::3], rgb[1::3], rgb[2::3] = todo[0::4], todo[1::4], todo[2::4]
    return ancho, alto, zlib.compress(bytes(rgb), 9), zlib.compress(todo[3::4], 9)


def fecha_larga(iso):
    try:
        a, m, d = int(iso[0:4]), int(iso[5:7]), int(iso[8:10])
        return "%d de %s de %d" % (d, MESES[m - 1], a)
    except (ValueError, TypeError, IndexError):
        return ""


def nota_texto(nota):
    if nota is None:
        return ""
    n = round(float(nota), 1)
    return ("%d" % n) if n == int(n) else ("%.1f" % n).replace(".", ",")


def crear_pdf(nombre, antes, titulo, despues, fecha, organizacion="", firma="", lema="", codigo="",
              verificar="", subtitulo="de superación", logo=None):
    """Devuelve los bytes del PDF.

    nombre     persona certificada
    antes      línea previa al título, p. ej. «ha superado la evaluación»
    titulo     cuestionario o programa
    despues    línea posterior, p. ej. «con una nota de 85 sobre 100»
    fecha      ISO (AAAA-MM-DD…)
    logo       bytes de un PNG para fondo oscuro, o None
    """
    nombre, antes, titulo, despues = _limpio(nombre), _limpio(antes), _limpio(titulo), _limpio(despues)
    organizacion, firma, lema, codigo, verificar = map(_limpio, (organizacion, firma, lema, codigo, verificar))
    c = []   # contenido de la página

    def color(rgb, trazo=False):
        c.append("%.3f %.3f %.3f %s" % (rgb + ("RG" if trazo else "rg",)))

    def centrado(texto, y, cuerpo, fuente="F1", rgb=TINTA, espaciado=0.0):
        negrita = fuente == "F2"
        x = (ANCHO - _ancho(texto, cuerpo, negrita, espaciado) + espaciado) / 2.0
        color(rgb)
        c.append(b"BT /%s %.2f Tf %.2f Tc %.2f %.2f Td " % (fuente.encode(), cuerpo, espaciado, x, y) + _cadena(texto) + b" Tj ET")

    def texto_en(texto, x, y, cuerpo, fuente="F1", rgb=GRIS, derecha=False):
        if derecha:
            x -= _ancho(texto, cuerpo, fuente == "F2")
        color(rgb)
        c.append(b"BT /%s %.2f Tf 0 Tc %.2f %.2f Td " % (fuente.encode(), cuerpo, x, y) + _cadena(texto) + b" Tj ET")

    # Banda superior y marco
    banda = 104.0
    color(MARINO)
    c.append("0 %.2f %.2f %.2f re f" % (ALTO - banda, ANCHO, banda))
    color(ORO)
    c.append("0 %.2f %.2f 5 re f" % (ALTO - banda - 5, ANCHO))
    color(ORO, trazo=True)
    c.append("1.2 w 26 26 %.2f %.2f re S" % (ANCHO - 52, ALTO - banda - 5 - 44))

    imagen = None
    if logo:
        try:
            imagen = _leer_png(logo)
        except Exception:
            imagen = None
    if imagen:
        alto_logo = 62.0
        ancho_logo = alto_logo * imagen[0] / imagen[1]
        c.append("q %.2f 0 0 %.2f 44 %.2f cm /Logo Do Q" % (ancho_logo, alto_logo, ALTO - banda + (banda - alto_logo) / 2))
    elif organizacion:
        texto_en(organizacion, 44, ALTO - banda / 2 - 9, 26, "F2", (1, 1, 1))
    if firma:
        texto_en(firma, ANCHO - 44, ALTO - banda / 2 - 5, 13, "F1", (0.93, 0.95, 0.98), derecha=True)

    # Cuerpo
    centrado("CERTIFICADO", 418, 38, "F2", MARINO, espaciado=5.0)
    centrado(subtitulo, 394, 14, "F1", ORO, espaciado=1.2)
    centrado("Se certifica que", 352, 14, "F1", GRIS)

    cuerpo_nombre = 32.0
    while cuerpo_nombre > 16 and _ancho(nombre, cuerpo_nombre, True) > ANCHO - 160:
        cuerpo_nombre -= 1
    centrado(nombre, 310, cuerpo_nombre, "F2", MARINO)
    mitad = max(120.0, min(260.0, _ancho(nombre, cuerpo_nombre, True) / 2 + 24))
    color(ORO, trazo=True)
    c.append("1.5 w %.2f 296 m %.2f 296 l S" % (ANCHO / 2 - mitad, ANCHO / 2 + mitad))

    centrado(antes, 264, 14, "F1", GRIS)
    cuerpo_titulo = 20.0
    lineas = _partir(titulo, cuerpo_titulo, True, ANCHO - 200)
    if len(lineas) > 2:
        cuerpo_titulo = 16.0
        lineas = _partir(titulo, cuerpo_titulo, True, ANCHO - 200)[:3]
    y = 232.0
    for linea in lineas:
        centrado(linea, y, cuerpo_titulo, "F2", TINTA)
        y -= cuerpo_titulo + 6
    if despues:
        centrado(despues, y - 4, 14, "F1", GRIS)
        y -= 24
    centrado(fecha_larga(fecha), max(y - 8, 118), 13, "F1", TINTA)

    # Pie
    color(GRIS, trazo=True)
    c.append("0.6 w 60 86 m 280 86 l S")
    if firma:
        texto_en(firma, 60, 70, 11.5, "F2", TINTA)
    if organizacion:
        texto_en(organizacion, 60, 55, 10.5, "F1", GRIS)
    if codigo:
        texto_en("Código de verificación", ANCHO - 60, 86, 9.5, "F1", GRIS, derecha=True)
        texto_en(codigo, ANCHO - 60, 70, 13, "F2", TINTA, derecha=True)
    if verificar:
        texto_en(verificar, ANCHO - 60, 55, 9.5, "F1", GRIS, derecha=True)
    if lema:
        centrado(lema, 38, 10.5, "F3", GRIS)

    contenido = b"\n".join(x if isinstance(x, bytes) else x.encode("ascii") for x in c)
    comprimido = zlib.compress(contenido, 9)

    objetos = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        None,  # página: se rellena abajo
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(comprimido) + comprimido + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>",
    ]
    recursos = b"/Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R >>"
    if imagen:
        ancho_px, alto_px, rgb, alfa = imagen
        n_logo = len(objetos) + 1
        mascara = b""
        if alfa:
            mascara = b" /SMask %d 0 R" % (n_logo + 1)
        objetos.append(b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8"
                       b" /Filter /FlateDecode%s /Length %d >>\nstream\n" % (ancho_px, alto_px, mascara, len(rgb)) + rgb + b"\nendstream")
        if alfa:
            objetos.append(b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 8"
                           b" /Filter /FlateDecode /Length %d >>\nstream\n" % (ancho_px, alto_px, len(alfa)) + alfa + b"\nendstream")
        recursos += b" /XObject << /Logo %d 0 R >>" % n_logo
    objetos[2] = (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Contents 4 0 R /Resources << %s >> >>"
                  % (ANCHO, ALTO, recursos))
    info = len(objetos) + 1
    objetos.append(b"<< /Title " + _cadena("Certificado - " + titulo) + b" /Author " + _cadena(organizacion or firma)
                   + b" /Subject " + _cadena(nombre) + b" >>")

    pdf, posiciones = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
    for n, obj in enumerate(objetos, 1):
        posiciones.append(len(pdf))
        pdf += b"%d 0 obj\n" % n + obj + b"\nendobj\n"
    inicio = len(pdf)
    pdf += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objetos) + 1)
    for p in posiciones:
        pdf += b"%010d 00000 n \n" % p
    pdf += b"trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objetos) + 1, info, inicio)
    return bytes(pdf)
