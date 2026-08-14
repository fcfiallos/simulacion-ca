# Simulación CA

Este proyecto implementa una **Autoridad Certificadora emulada** y un pequeño servicio de firma digital usando **Azure Functions** y **Python**.

## Descripción

El archivo `function_app.py` expone tres endpoints HTTP:

1. **Generador de firmas / certificado PKCS#12**  
   Crea un archivo `.p12` con una clave privada RSA y un certificado autofirmado.

2. **Validador forense de firmas externas**  
   Recibe un archivo `.p12` en Base64, lo decodifica, extrae el certificado y valida que la cédula del titular coincida con la esperada.

3. **Motor de firma de obra**  
   Usa la clave privada del archivo `.p12` para firmar un hash de obra y devuelve la firma en Base64.

---

## Tecnologías usadas

- Python
- Azure Functions
- Cryptography
- PKCS#12
- RSA 4096
- SHA-512

---

## Requisitos

- Python 3.10 o superior
- Azure Functions Core Tools
- Dependencias Python instaladas con `pip`

### Dependencias principales

```bash
pip install azure-functions cryptography
```

---

## Estructura principal

```text
function_app.py
```

---

## Endpoints

### 1) `POST /api/ca_emulada`

Genera un archivo `.p12` autofirmado para descarga.

#### Cuerpo de la petición

```json
{
  "name": "Juan",
  "surname": "Pérez",
  "cedula": "0102030405",
  "password": "123456"
}
```

#### Respuesta
- Devuelve un archivo `firma_<cedula>.p12`
- Content-Type: `application/x-pkcs12`

#### Validaciones
- Si faltan datos, responde `400`
- Si ocurre un error, responde `500`

---

### 2) `POST /api/validar_firma_externa`

Valida un contenedor PKCS#12 y compara la cédula del certificado con la esperada.

#### Cuerpo de la petición

```json
{
  "p12Base64": "BASE64_DEL_ARCHIVO_P12",
  "password": "123456",
  "cedula": "0102030405"
}
```

#### Respuesta
- `"1"` si la cédula coincide
- `"0"` si no coincide o si ocurre algún error

---

### 3) `POST /api/firmar_obra`

Firma criptográficamente un hash de obra usando la clave privada contenida en el `.p12`.

#### Cuerpo de la petición

```json
{
  "p12Base64": "BASE64_DEL_ARCHIVO_P12",
  "password": "123456",
  "hashObra": "HASH_DE_LA_OBRA"
}
```

#### Respuesta

```json
{
  "status": "signed",
  "firmaDigital": "FIRMA_EN_BASE64",
  "algoritmo": "SHA512withRSA"
}
```

#### Errores
- `400` si faltan datos
- `401` si la contraseña es incorrecta o el archivo está dañado

---

## Flujo general

1. El usuario envía sus datos personales.
2. El sistema genera un certificado autofirmado y un archivo `.p12`.
3. Ese `.p12` puede validarse posteriormente.
4. El módulo de firma usa la clave privada para firmar un hash de obra.

---

## Detalles criptográficos

- **Clave privada:** RSA 4096 bits
- **Firma:** PKCS#1 v1.5
- **Hash:** SHA-512
- **Certificado:** autofirmado
- **Formato de exportación:** PKCS#12 (`.p12`)

---

## Notas

- El endpoint `validar_firma_externa` busca la cédula dentro del certificado usando el OID estándar `2.5.4.5` (`serialNumber`).
- Si la contraseña del `.p12` es incorrecta, la carga del certificado fallará.
- El servicio está pensado como una **simulación** o **prueba técnica**, no como una CA de producción.

---

## Ejemplo de uso

### Generar firma `.p12`

```bash
curl -X POST https://<tu-funcion>.azurewebsites.net/api/ca_emulada \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Juan",
    "surname": "Pérez",
    "cedula": "0102030405",
    "password": "123456"
  }' --output firma_0102030405.p12
```

### Validar firma externa

```bash
curl -X POST https://<tu-funcion>.azurewebsites.net/api/validar_firma_externa \
  -H "Content-Type: application/json" \
  -d '{
    "p12Base64": "BASE64_DEL_P12",
    "password": "123456",
    "cedula": "0102030405"
  }'
```

### Firmar una obra

```bash
curl -X POST https://<tu-funcion>.azurewebsites.net/api/firmar_obra \
  -H "Content-Type: application/json" \
  -d '{
    "p12Base64": "BASE64_DEL_P12",
    "password": "123456",
    "hashObra": "abc123hash"
  }'
```

---

## Licencia

Uso académico / demostrativo.
