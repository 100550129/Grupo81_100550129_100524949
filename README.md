# VozSegura

**Buzón de denuncias anónimas cifradas**

Criptografía y Seguridad Informática — Grupo 81 (UC3M)

**Autores:** Mario Gómez-Gordo Pérez y Nicolás Prado García


## Qué hace

VozSegura es un programa para enviar denuncias de forma anónima, sin crear cuenta ni dar datos personales. Solo los miembros registrados del consejo pueden leer las denuncias y responderlas. 

## Cómo funciona

Hay tres tipos de personas:

**El administrador** arranca el programa y lo prepara.
- La primera vez crea la frase de paso del sistema y la contraseña de administración. Deben ser distintas y cumplir las mismas normas que cualquier contraseña (mínimo 12 caracteres, una mayúscula, un número y un símbolo).
- Da de alta a los miembros del consejo. Para cada alta se le pide la contraseña de administración.

**El denunciante** no necesita cuenta.
1. Escribe su denuncia en el menú.
2. Recibe un **código de seguimiento**, que debe apuntar porque no se puede recuperar, y un **recibo firmado** que se guarda en la carpeta `recibos/`.
3. Más adelante usa su código para leer las respuestas del consejo. Con el recibo puede comprobar que su denuncia sigue registrada y no se ha alterado.

**El miembro del consejo** tiene usuario y contraseña, y opcionalmente una segunda verificación.
1. Inicia sesión.
2. Ve la lista de denuncias, lee la que elija y la responde.
3. Su respuesta queda cifrada y firmada con su nombre.

## Menú

| Opción | Qué hace |
|---|---|
| 1 | Registrar usuario del consejo |
| 2 | Iniciar sesión (miembros del consejo) |
| 3 | Enviar una denuncia (anónima) |
| 4 | Consultar una denuncia con mi código |
| 5 | Verificar un recibo |
| 6 | Verificar el registro de auditoría |
| 0 | Salir |

Dentro de la sesión de un miembro: ver denuncias, leer una denuncia, responder a una denuncia y cerrar sesión.

## Segunda verificación (opcional)

Al registrar un usuario se puede activar. Al iniciar sesión, después de la contraseña, se pide un código de 6 dígitos que cambia cada 90 segundos y solo sirve una vez. Ese código se obtiene ejecutando: ```python calculador.py```

El calculador pide usuario y contraseña y muestra el código con una cuenta atrás.

## Instalación y ejecución

Probado con Python 3.13.2 y `cryptography` 50.0.2, en Windows.

```bash
git clone https://github.com/100550129/Trabajo_final_criptografia.git
cd Trabajo_final_criptografia
python -m venv .venv
```

Activar el entorno:
- Windows (PowerShell): `.venv\Scripts\Activate.ps1`
- Linux o macOS: `source .venv/bin/activate`

Instalar y arrancar:

```bash
pip install -r requirements.txt
python -m buzon
```

La primera vez, el programa pide crear la frase de paso del sistema y la contraseña de administración. Los datos se guardan en `data/` y los recibos en `recibos/`; ambas carpetas se crean solas y no se suben a Git.

## Pruebas

```bash
python -m unittest discover -s tests
```

Incluye pruebas positivas y negativas (datos manipulados, firmas alteradas, contraseñas incorrectas, códigos repetidos...). Tardan un par de minutos. En Windows se omite una prueba, la de los permisos de ficheros, que solo se prueba en Linux y macOS.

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
```