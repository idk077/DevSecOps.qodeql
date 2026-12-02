import ipaddress
import sqlite3
import subprocess
from flask import Flask, jsonify, request

app = Flask(__name__)


# Remediación 1: Consultas parametrizadas (CWE-89) y respuesta JSON (CWE-79)
@app.route("/usuario")
def obtener_usuario():
    username = request.args.get("username", "").strip()
    if not username:
        return jsonify({"error": "El parámetro 'username' es obligatorio"}), 400

    with sqlite3.connect("usuarios.db") as conn:
        cursor = conn.cursor()
        # En producción, sustituye '*' únicamente por las columnas necesarias
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        usuarios = cursor.fetchall()

    return jsonify({"usuarios": usuarios})


# Remediación 2: Validación estricta de IP y ejecución sin shell (CWE-78)
@app.route("/ping")
def hacer_ping():
    ip_raw = request.args.get("ip", "").strip()
    try:
        # Garantiza que la entrada sea estrictamente una dirección IPv4 o IPv6 válida
        ip_valida = str(ipaddress.ip_address(ip_raw))
    except ValueError:
        return jsonify({"error": "Dirección IP inválida"}), 400

    try:
        # Argumentos en lista y shell=False (por defecto) bloquean inyección de comandos
        proceso = subprocess.run(
            ["ping", "-c", "1", ip_valida],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        return jsonify({"ip": ip_valida, "salida": proceso.stdout})
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Tiempo de espera agotado"}), 504
    except subprocess.CalledProcessError:
        return jsonify({"error": "No se pudo alcanzar el host"}), 502


if __name__ == "__main__":
    # Remediación 3: Desactivar modo debug (CWE-215 / CWE-489)
    app.run(debug=False)
