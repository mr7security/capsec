# Dashboard de cuestionarios de ciberseguridad

Panel web interno para enviar cuestionarios de ciberseguridad por correo, ver quién
ha respondido y sacar estadísticas de las respuestas. Mismo planteamiento que
`dashboard-ia` y `dashboard-sensores`: Python con librería estándar (`proxy.py`),
páginas HTML sin dependencias, datos en ficheros y servicio systemd.

## Cómo funciona

1. Subes la lista de personas en CSV y creas un cuestionario (o cargas los de ejemplo).
2. Haces un **envío**: el servidor manda por SMTP un correo a cada persona con un
   enlace personal, del tipo `http://servidor:8092/c/<enlace>`.
3. La persona abre el enlace en el navegador y responde. No hay usuario ni contraseña:
   el enlace la identifica y solo admite una respuesta.
4. El panel muestra quién ha respondido, quién falta y las estadísticas.

Dos tipos de cuestionario:

- **Evaluación**: preguntas con respuesta correcta. Se calcula la nota (0 a 100) y,
  si quieres, la persona ve al terminar sus aciertos y la explicación de cada pregunta.
  Las opciones se muestran en orden distinto a cada persona.
- **Encuesta**: sin respuestas correctas ni nota.

Tipos de pregunta: una respuesta, varias respuestas, escala del 1 al 5 y texto libre
(opcional, no puntúa).

## La saga de cuestionarios

`ejemplos.json` trae seis cuestionarios ordenados por dificultad, que se cargan con un
botón desde **Administración → Cuestionarios**:

| Nivel | Cuestionario | Tipo | Preguntas |
|---|---|---|---|
| 0 | Punto de partida: hábitos en el puesto | Encuesta | 7 |
| 1 | Lo básico del puesto | Evaluación | 8 |
| 2 | Correos y mensajes sospechosos | Evaluación | 10 |
| 3 | Enlaces, direcciones y páginas falsas | Evaluación | 10 |
| 4 | Fraudes dirigidos a la empresa | Evaluación | 10 |
| 5 | Casos avanzados | Evaluación | 10 |

Cada uno empieza con una introducción en tres partes: de qué trata, cómo responder y
qué buscamos medir. Son un punto de partida: se editan desde el panel.

## Certificados

Quien aprueba una evaluación puede recibir un certificado en PDF (A4 apaisado, con el
logo, su nombre, el cuestionario, la nota, la fecha y un código de verificación). Lo
genera `certificado.py` sin dependencias externas.

- **Por evaluación**: uno por cada cuestionario aprobado.
- **Del programa**: uno final para quien apruebe todos los cuestionarios marcados como
  «forma parte del programa» (en la saga, los niveles 1 a 5). El nombre del programa
  está en `programa`, en `config.json`.
- **Cómo llega**: en un correo de enhorabuena, con el PDF adjunto y un botón para volver
  a descargarlo desde su enlace personal (`/cert/<enlace>.pdf`).
- **Automático o manual**: al crear un envío se elige si el certificado sale solo cuando
  alguien aprueba; se puede cambiar después en la ficha del envío. Siempre se puede
  enviar o reenviar a mano: desde la fila de la persona en «Quién ha respondido», en
  bloque desde la ficha del envío y, el del programa, desde la pestaña Personas.
- **Verificación**: `/v/<código>` confirma que un código corresponde a un certificado
  real. La dirección solo se imprime en el PDF si `url_base` usa un nombre y no una IP.

## Pestañas

| Pestaña | Qué muestra |
|---|---|
| Resumen | Participación, nota media, aprobados, respuestas por día, participación por departamento y preguntas con más fallos |
| Envíos | Cada envío con su estado y progreso; al pulsar, detalle y acciones (recordatorio, reintentar, cerrar, cambiar fecha, borrar) |
| Quién ha respondido | Una fila por persona y envío: respondido, abierto sin responder, sin abrir o error de envío; al pulsar, sus respuestas. El administrador tiene un botón para reenviar el correo a quien no ha respondido |
| Preguntas | Aciertos por pregunta y reparto de respuestas de cada opción; comentarios de texto libre |
| Comparativa | Evolución entre envíos, matrices por departamento y envío, mapa de participación frente a nota |
| Departamentos | Participación y nota media por departamento y por empresa |
| Personas | Historial de cada persona en todos los envíos |
| Administración | Nuevo envío, cuestionarios, destinatarios y correo (solo administrador) |

Lectura de las métricas:

- **Del envío a la respuesta**: embudo de destinatarios, correos enviados, enlaces abiertos, respuestas y aprobados.
- **Aciertos por tema**: cada pregunta de evaluación lleva un tema (se pone en el editor) y el panel agrupa los aciertos por tema.
- **Comparativa**: evolución entre envíos con su variación, matrices de nota y de participación por departamento y envío, y mapa de participación frente a nota.
- **Error más común**: en cada pregunta, la opción incorrecta más elegida.
- **Lista de refuerzo** (pestaña Personas): quien tiene dos o más cuestionarios sin responder o alguna evaluación por debajo del aprobado. Si lo supera en un intento posterior, sale de la lista.
- **Reenvíos en bloque** (administrador, en «A reforzar» y en «Quién ha respondido»): «Recordar a los pendientes» reenvía el correo a quien no ha respondido y sigue a tiempo; «Nuevo envío» crea un envío nuevo, copia del original y titulado «… · nuevo intento», para quien no aprobó o se quedó sin responder con el plazo cerrado, porque su enlace ya no admite respuestas.
- **Cuánto tardan en responder** y cuántas respuestas llegan tras un recordatorio.
- **Resumen para Dirección**: página imprimible o PDF, sin nombres, con lo que haya filtrado en ese momento.
- **Informe para Gerencia**: página imprimible o PDF con nombres. Resumen por departamento y, para cada uno, quién ha respondido con su nota y quién no ha respondido. Respeta los filtros: con un departamento elegido sale solo el suyo.
- **Grupos pequeños**: la nota de un departamento no se muestra si tiene menos respuestas que `min_grupo` (5).

Filtros comunes: envío, empresa y departamento. Todas las tablas se exportan a CSV
(separado por punto y coma, se abre directamente en Excel). Tema claro u oscuro.

## Instalar o actualizar en Ubuntu

    sudo bash instalar.sh
    sudo nano /etc/dashboard-cuestionarios.env       # correo y contraseña de administrador
    sudo nano /opt/dashboard-cuestionarios/config.json   # url_base
    sudo systemctl restart dashboard-cuestionarios

El instalador crea el usuario de sistema `dashboard-cuestionarios`, copia todo a
`/opt/dashboard-cuestionarios` y reinicia el servicio. No pisa `config.json`, el
`.env` ni los datos.

## Correo (`/etc/dashboard-cuestionarios.env`)

| Variable | Para qué |
|---|---|
| `SMTP_SERVIDOR`, `SMTP_PUERTO` | Servidor de correo por el que salen los mensajes |
| `SMTP_SEGURIDAD` | `auto` (STARTTLS si el servidor lo ofrece), `starttls`, `ssl` o `ninguna` |
| `SMTP_USUARIO`, `SMTP_CLAVE` | Solo si el servidor pide autenticación |
| `SMTP_REMITENTE`, `SMTP_NOMBRE` | Dirección y nombre que ve la plantilla |
| `SMTP_RESPONDER_A` | Opcional: a dónde llegan las respuestas al correo |
| `SMTP_VERIFICAR_TLS` | `0` solo si el relay interno usa un certificado que el equipo no reconoce |

Con un relay interno basta con servidor, puerto 25 y remitente. Con Exchange Online lo
habitual es un conector que acepte el correo desde la IP de este servidor; el remitente
debe ser de un dominio propio para que pase SPF y DMARC.

En la pestaña **Administración → Correo** hay un botón para mandar un correo de prueba
y ver cómo queda en Outlook.

Los correos salen de uno en uno, con la pausa de `pausa_envio_segundos` entre ellos.
Si el servicio se reinicia a mitad de un envío, lo que faltaba queda como «Sin enviar»
y se retoma desde la ficha del envío con **Reintentar**.

## Configuración (`config.json`)

- `puerto`, `escucha`: dónde escucha el servidor (por defecto `0.0.0.0:8092`).
- `url_base`: dirección con la que la plantilla llega al servidor, por ejemplo
  `http://srvmonitoring03:8092`. Es la que va en los enlaces de los correos. Vacía, se
  usa la dirección desde la que el administrador crea el envío.
- `organizacion`, `firma`, `lema`, `contacto`: textos del correo y del formulario.
- `aprobado`: nota mínima por defecto para aprobar una evaluación (70).
- `pausa_envio_segundos`: espera entre correos (1).
- `programa`: nombre del programa en el certificado final.
- `min_grupo`: respuestas mínimas para mostrar la nota de un departamento (5).
- `nombre_servidor`: nombre que se muestra bajo el reloj. Vacío: el nombre de la máquina.
- `empresas`: nombre de cada sociedad por dominio de correo, para quien no la traiga en el CSV.

## Destinatarios

En **Administración → Destinatarios** la lista se mantiene de dos formas, que se pueden combinar:

- **A mano**: una o varias direcciones, una por línea o pegadas desde Outlook
  (`Nombre <correo>; …`), con su departamento y empresa. Si la persona ya está, se actualiza.
- **CSV** (opcional), para cargar muchas de una vez.

Los **grupos son los departamentos**: se marcan personas en la lista, se escribe el
departamento (uno existente o uno nuevo) y se pasan a ese grupo. En **Nuevo envío** cada
departamento aparece como un botón que marca o desmarca al grupo entero.

### Control por cuestionario

La pestaña **Quién ha respondido** abre en «Control por cuestionario»: se elige un
cuestionario y se ve una fila por persona, sumando todos los envíos que se le han hecho.

- **Aprobaron**: tienen al menos una respuesta con la nota de aprobado, con el intento en
  que lo lograron.
- **Reprobaron**: respondieron, pero ninguna respuesta llega al aprobado.
- **Sin responder**: no han respondido en ningún envío.

Para cada persona se muestran los intentos (veces que ha respondido), la mejor nota y los
reenvíos (recordatorios más envíos nuevos). Al pulsar una fila se ve cada envío e intento.
Al final de cada fila, «Reenviar» manda un recordatorio a quien aún puede responder y
«Nuevo intento» envía el cuestionario otra vez, con un enlace nuevo, a quien no aprobó o se
quedó sin plazo. Los nuevos intentos del mismo día se juntan en un solo envío.
«Detalle por envío» conserva la vista anterior, con una fila por persona y envío.

### Repetidos y buzones genéricos

En Destinatarios, el botón **Revisar repetidos y genéricos** analiza la lista real del panel:

- **Posibles personas repetidas**: nombres que coinciden con correos distintos. Se elige el
  correo que se conserva y se fusionan: los demás salen de la lista y, en los envíos ya
  hechos, sus respuestas pasan al correo conservado. Si no son la misma persona, se marca
  y no se vuelve a proponer.
- **Posibles buzones genéricos** (como `cargas@`): se quitan de la lista y, si se quiere,
  también de los envíos ya hechos.

Un mismo correo nunca aparece dos veces: la lista se guarda por correo.

### Formato del CSV

    correo;nombre;departamento;empresa
    nombre.apellido@empresa.es;Nombre Apellido;Administración;Empresa

Vale separado por punto y coma, coma o tabulador, con o sin cabecera, en UTF-8 o en el
formato que guarda Excel. Solo el correo es obligatorio. También sirve una exportación
de usuarios de Entra ID: reconoce las columnas `userPrincipalName`/`mail`,
`displayName`, `department` y `companyName`.

Subir un CSV añade y actualiza por correo; con «Sustituir la lista actual» la reemplaza.

## Quién ve qué

| Configuración | Ver resultados | Crear, enviar y borrar |
|---|---|---|
| Solo `DASH_CLAVE_ADMIN` | Solo el administrador | Administrador |
| `DASH_USUARIO` + `DASH_CLAVE` y `DASH_CLAVE_ADMIN` | Quien tenga usuario y contraseña | Administrador |
| Nada | Cualquiera en la red | Nadie |

El formulario (`/c/...`) no pide contraseña a nadie: se entra con el enlace personal.
La sesión de administrador dura 8 horas.

## Seguridad y privacidad

- Las respuestas son nominales. Conviene avisar a la plantilla de que lo son y de
  para qué se usan, y dar acceso al panel solo a quien deba verlo.
- Los enlaces personales no se muestran en el panel ni se exportan. Quien tenga un
  enlace puede responder en nombre de esa persona una sola vez.
- El correo recuerda que nunca se pide la contraseña y con qué dirección empieza el
  enlace legítimo. Usa en `url_base` un nombre reconocible de la red interna.
- «Abierto» es orientativo: algunos filtros de correo visitan los enlaces antes que la
  persona. «Respondido» es exacto.
- El servidor habla HTTP sin cifrar. En una red que no sea de confianza, ponlo detrás
  de nginx o Caddy con HTTPS, cambia `escucha` a `127.0.0.1` y pon la dirección
  `https://` en `url_base`.
- Las contraseñas viven en `/etc/dashboard-cuestionarios.env` (root, 600), nunca en
  el repositorio. `config.json` y `data/` están en `.gitignore`.
- El servicio corre sin privilegios y solo puede escribir en `data/`.

## Datos

Todo se guarda en `data/almacen.json`: cuestionarios, destinatarios y envíos con sus
respuestas. Para hacer copia basta con copiar ese fichero. Cada envío guarda su propia
copia del cuestionario, así que editar o borrar un cuestionario no altera los envíos
ya hechos.

## Probar en local

    python3 proxy.py --demo        # datos simulados, no toca el disco ni envía correo
    python3 proxy.py               # datos reales

Abre http://localhost:8092

## Rutas

- `/` panel · `/api/datos` JSON · `/api/salud` sin autenticación
- `/c/<enlace>` formulario · `/api/c/<enlace>` lectura y envío de respuestas
- `/cert/<enlace>.pdf` certificado de la evaluación · `/cert/<enlace>/saga.pdf` certificado del programa · `/v/<código>` verificación
