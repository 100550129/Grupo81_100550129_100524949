# VozSegura

**Buzón de denuncias anónimas cifradas**  
*Criptografía y Seguridad Informática — Grupo 81 (UC3M)*  
**Autor:** Mario Gómez-Gordo Pérez y Nicolás Prado García

---

## Descripción

**VozSegura** es una aplicación de consola que permite enviar denuncias de forma anónima sin necesidad de crear una cuenta ni aportar datos personales. Únicamente los miembros registrados del consejo pueden descifrar las denuncias y responderlas.

Al enviar una denuncia, el denunciante recibe:
1. Un código de seguimiento aleatorio (del cual el sistema conserva únicamente su hash SHA-256) para consultar las respuestas del consejo.
2. Un recibo firmado digitalmente que acredita que la denuncia fue registrada sin alteraciones.

---

## Estructura del proyecto

La lógica criptográfica está desacoplada del resto de la aplicación:

```text
buzon_proyecto/
├── buzon/
│   ├── __main__.py      # Punto de entrada de la aplicación
│   ├── menu.py          # Interfaz de consola, menús y validación de entradas
│   ├── logica.py        # Operaciones del buzón (enviar, leer, responder, consultar y verificar recibos)
│   ├── usuarios.py      # Registro, política de contraseñas, inicio de sesión y bloqueo
│   ├── cifrado.py       # Primitivas y operaciones criptográficas
│   ├── ficheros.py      # Almacenamiento seguro en disco y gestión de permisos
│   └── registro.py      # Registro de auditoría encadenado con HMAC-SHA256
├── calculador.py        # Herramienta externa para generar códigos TOTP (2FA)
├── tests/               # Batería de pruebas unitarias positivas y negativas
├── data/                # Usuarios, claves protegidas, denuncias cifradas y log de auditoría
├── recibos/             # Recibos firmados generados al enviar denuncias
└── requirements.txt     # Dependencias del proyecto