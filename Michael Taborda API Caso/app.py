from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

app = Flask(__name__)

# Configuración de la base de datos
DATABASE = 'users.db'

def init_db():
    """Inicializa la base de datos y crea la tabla de usuarios"""
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

def get_db_connection():
    """Establece conexión con la base de datos"""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/')
def home():
    """Endpoint de bienvenida"""
    return jsonify({
        "message": "Bienvenido a la API de Autenticación",
        "endpoints": {
            "registro": "POST /registro",
            "login": "POST /login",
            "usuarios": "GET /usuarios"
        }
    })

@app.route('/registro', methods=['POST'])
def registro():
    """
    Endpoint para registro de nuevos usuarios
    Recibe: JSON con 'username' y 'password'
    Retorna: Mensaje de éxito o error
    """
    try:
        # Obtener datos del request
        data = request.get_json()
        
        # Validar que se recibieron los datos necesarios
        if not data or 'username' not in data or 'password' not in data:
            return jsonify({
                "error": "Datos incompletos. Se requiere username y password",
                "status": 400
            }), 400
        
        username = data['username']
        password = data['password']
        
        # Validar que los campos no estén vacíos
        if not username.strip() or not password.strip():
            return jsonify({
                "error": "Username y password no pueden estar vacíos",
                "status": 400
            }), 400
        
        # Hashear la contraseña
        password_hash = generate_password_hash(password)
        
        # Guardar usuario en la base de datos
        conn = get_db_connection()
        try:
            conn.execute(
                'INSERT INTO users (username, password) VALUES (?, ?)',
                (username, password_hash)
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return jsonify({
                "error": "El usuario ya existe",
                "status": 409
            }), 409
        finally:
            conn.close()
        
        return jsonify({
            "message": "Usuario registrado exitosamente",
            "username": username,
            "status": 201
        }), 201
        
    except Exception as e:
        return jsonify({
            "error": f"Error interno del servidor: {str(e)}",
            "status": 500
        }), 500

@app.route('/login', methods=['POST'])
def login():
    """
    Endpoint para inicio de sesión
    Recibe: JSON con 'username' y 'password'
    Retorna: Mensaje de autenticación exitosa o error
    """
    try:
        # Obtener datos del request
        data = request.get_json()
        
        # Validar que se recibieron los datos necesarios
        if not data or 'username' not in data or 'password' not in data:
            return jsonify({
                "error": "Datos incompletos. Se requiere username y password",
                "status": 400
            }), 400
        
        username = data['username']
        password = data['password']
        
        # Buscar usuario en la base de datos
        conn = get_db_connection()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()
        conn.close()
        
        # Verificar si el usuario existe y la contraseña es correcta
        if user is None or not check_password_hash(user['password'], password):
            return jsonify({
                "error": "Error en la autenticación: usuario o contraseña incorrectos",
                "status": 401
            }), 401
        
        return jsonify({
            "message": "Autenticación satisfactoria",
            "username": username,
            "status": 200
        }), 200
        
    except Exception as e:
        return jsonify({
            "error": f"Error interno del servidor: {str(e)}",
            "status": 500
        }), 500

@app.route('/usuarios', methods=['GET'])
def listar_usuarios():
    """
    Endpoint para listar todos los usuarios (solo para testing)
    """
    conn = get_db_connection()
    usuarios = conn.execute('SELECT id, username FROM users').fetchall()
    conn.close()
    
    usuarios_list = [dict(user) for user in usuarios]
    
    return jsonify({
        "usuarios": usuarios_list,
        "total": len(usuarios_list),
        "status": 200
    })

if __name__ == '__main__':
    # Inicializar la base de datos
    init_db()
    print("Base de datos inicializada correctamente")
    
    # Ejecutar la aplicación
    print("Iniciando servidor en http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)