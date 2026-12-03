import ipaddress
import sqlite3
import subprocess
from flask import Flask, jsonify, request

app = Flask(__name__)

# Remediación 1: Consultas parametrizadas contra SQL Injection (CWE-89)
@app.route("/usuario")
def obtener_usuario():
    username = request.args.get("username", "").strip()
    if not username:
        return jsonify({"error": "Parámetro username requerido"}), 400

    with sqlite3.connect("usuarios.db") as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        filas = cursor.fetchall()

    return jsonify({"usuarios": filas})

# Remediación 2: Validación de IP y shell=False contra Command Injection (CWE-78)
@app.route("/ping")
def hacer_ping():
    ip = request.args.get("ip", "").strip()
    try:
        ip_valida = ipaddress.ip_address(ip)
    except ValueError:
        return jsonify({"error": "Dirección IP inválida"}), 400

    resultado = subprocess.check_output(
        ["ping", "-c", "1", str(ip_valida)],
        shell=False,
        text=True,
        timeout=5
    )
    return jsonify({"salida": resultado})

# Remediación 3: Desactivar modo debug (CWE-489)
if __name__ == "__main__":
    app.run(debug=False)
