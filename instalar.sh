#!/usr/bin/env bash
# Instala el dashboard como servicio systemd en Ubuntu.
# Uso:  sudo bash instalar.sh
set -euo pipefail

NOMBRE=dashboard-cuestionarios
DESTINO=/opt/$NOMBRE
ORIGEN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $EUID -ne 0 ]]; then echo "Ejecuta con sudo: sudo bash instalar.sh"; exit 1; fi
command -v python3 >/dev/null || { echo "Falta python3 (sudo apt install python3)"; exit 1; }

id -u $NOMBRE >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin $NOMBRE

mkdir -p "$DESTINO/data"
install -m 644 "$ORIGEN/proxy.py" "$ORIGEN/certificado.py" "$ORIGEN/index.html" "$ORIGEN/formulario.html" "$ORIGEN/ejemplos.json" \
               "$ORIGEN/logo-oscuro.png" "$ORIGEN/logo-claro.png" "$DESTINO/"
[[ -f "$DESTINO/config.json" ]] || install -m 644 "$ORIGEN/config.ejemplo.json" "$DESTINO/config.json"
chown -R root:root "$DESTINO"
chown -R $NOMBRE:$NOMBRE "$DESTINO/data"
chmod 750 "$DESTINO/data"

if [[ ! -f /etc/$NOMBRE.env ]]; then
  install -m 600 -o root -g root "$ORIGEN/$NOMBRE.env.ejemplo" /etc/$NOMBRE.env
  echo ">> Creado /etc/$NOMBRE.env: edítalo y pon el servidor de correo y la contraseña de administrador."
fi

install -m 644 "$ORIGEN/$NOMBRE.service" /etc/systemd/system/$NOMBRE.service
systemctl daemon-reload
systemctl enable --now $NOMBRE.service
systemctl restart $NOMBRE.service

PUERTO=$(python3 -c "import json;print(json.load(open('$DESTINO/config.json')).get('puerto',8092))")
echo
echo "Instalado. Estado:   systemctl status $NOMBRE"
echo "Registro:            journalctl -u $NOMBRE -f"
echo "Panel:               http://$(hostname -I | awk '{print $1}'):$PUERTO"
