import azure.functions as func
import json
import base64  # <--- ESTA ES LA LÍNEA QUE FALTABA
import logging
import datetime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import pkcs12

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

# --- FUNCIÓN 1: GENERADOR DE FIRMAS (CA EMULADA) ---
@app.route(route="ca_emulada", methods=["POST"])
def ca_emulada(req: func.HttpRequest) -> func.HttpResponse:
    logging.info('Generando archivo .p12 para descarga...')
    try:
        req_body = req.get_json()
        name = req_body.get('name')
        cedula = req_body.get('cedula')
        surname = req_body.get('surname') 
        password = req_body.get('password').encode()

        if not all([name, cedula, surname, password]): 
            return func.HttpResponse("Faltan datos", status_code=400)

        full_name = f"{name} {surname}"
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, full_name),
            x509.NameAttribute(NameOID.SERIAL_NUMBER, cedula),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Entidad Certificadora de Prueba"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "EC"),
        ])

        cert = x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(
            private_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(
            datetime.datetime.utcnow()).not_valid_after(
            datetime.datetime.utcnow() + datetime.timedelta(days=730)).sign(private_key, hashes.SHA512())

        p12_data = pkcs12.serialize_key_and_certificates(
            b"firma_autor", private_key, cert, None, serialization.BestAvailableEncryption(password)
        )

        filename = f"firma_{cedula}.p12"
        headers = {
            "Content-Disposition": f"attachment; filename={filename}",
            "Content-Type": "application/x-pkcs12"
        }
        return func.HttpResponse(p12_data, headers=headers, status_code=200)
    except Exception as e:
        return func.HttpResponse(f"Error: {str(e)}", status_code=500)


# --- FUNCIÓN 2: VALIDADOR FORENSE DE FIRMAS ---
@app.route(route="validar_firma_externa", methods=["POST"])
def validar_firma_externa(req: func.HttpRequest) -> func.HttpResponse:
    logging.info('Iniciando validación forense de contenedor PKCS#12...')
    try:
        req_body = req.get_json()
        p12_base64 = req_body.get('p12Base64')
        password = req_body.get('password').encode()
        cedula_esperada = str(req_body.get('cedula')).strip()

        # 1. Decodificar (Aquí ya no dará error porque añadimos 'import base64')
        p12_binary = base64.b64decode(p12_base64)

        # 2. Cargar certificado
        private_key, certificate, additional_certs = pkcs12.load_key_and_certificates(p12_binary, password)

        # 3. EXTRAER CÉDULA USANDO EL OID ESTÁNDAR (2.5.4.5)
        cedula_encontrada = None
        for attribute in certificate.subject:
            if attribute.oid.dotted_string == '2.5.4.5' or attribute.oid._name == 'serialNumber':
                cedula_encontrada = str(attribute.value).strip()
                break

        logging.info(f"COMPARACIÓN -> Esperada: '{cedula_esperada}' | Encontrada: '{cedula_encontrada}'")

        if cedula_encontrada == cedula_esperada:
            logging.info("✅ COINCIDENCIA EXITOSA")
            return func.HttpResponse("1", status_code=200)
        else:
            logging.warning("❌ DISCREPANCIA")
            return func.HttpResponse("0", status_code=200)

    except Exception as e:
        logging.error(f"Fallo en validación: {str(e)}")
        return func.HttpResponse("0", status_code=200)


# --- FUNCIÓN 3: EL MOTOR DE FIRMA (USO DE CREDENCIAL) ---
@app.route(route="firmar_obra", methods=["POST"])
def firmar_obra(req: func.HttpRequest) -> func.HttpResponse:
    logging.info('Iniciando proceso de firma digital de obra...')
    try:
        req_body = req.get_json()
        p12_base64 = req_body.get('p12Base64')
        password = req_body.get('password').encode()
        # El hash_obra es lo que Edlith genera al analizar la imagen
        hash_obra = req_body.get('hashObra') 

        if not all([p12_base64, password, hash_obra]):
            return func.HttpResponse("Faltan datos para firmar", status_code=400)

        # 1. Decodificar el .p12 de la base de datos
        p12_binary = base64.b64decode(p12_base64)

        # 2. Cargar la LLAVE PRIVADA del autor
        # Esto falla si la contraseña enviada desde el frontend es incorrecta
        private_key, certificate, additional_certs = pkcs12.load_key_and_certificates(
            p12_binary, 
            password
        )

        # 3. REALIZAR LA FIRMA CRIPTOGRÁFICA (RSA-4096 + SHA-512)
        # Firmamos el hash que nos mandó el Módulo B
        from cryptography.hazmat.primitives.asymmetric import padding
        
        signature = private_key.sign(
            hash_obra.encode(),
            padding.PKCS1v15(), # Estándar de compatibilidad
            hashes.SHA512()    # Requerimiento institucional
        )

        # 4. RESPUESTA: Devolvemos la firma digital en Base64
        return func.HttpResponse(
            json.dumps({
                "status": "signed",
                "firmaDigital": base64.b64encode(signature).decode('utf-8'),
                "algoritmo": "SHA512withRSA"
            }),
            mimetype="application/json",
            status_code=200
        )

    except Exception as e:
        logging.error(f"Error en el acto de firma: {str(e)}")
        return func.HttpResponse(
            json.dumps({"error": "Contraseña de firma incorrecta o archivo dañado"}),
            status_code=401
        )