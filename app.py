import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)

# Vulnerabilidad 1: SQL Injection (CWE-89)
@app.route("/usuario")
def obtener_usuario():
    username = request.args.get("username")
    conn = sqlite3.connect("usuarios.db")
    cursor = conn.cursor()
    # Concatenación insegura
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return str(cursor.fetchall())

# Vulnerabilidad 2: Command Injection (CWE-78)
@app.route("/ping")
def hacer_ping():
    ip = request.args.get("ip")
    # Uso inseguro de shell=True con entrada del usuario
    resultado = subprocess.check_output(f"ping -c 1 {ip}", shell=True)
    return resultado

if __name__ == "__main__":
    app.run(debug=True)

