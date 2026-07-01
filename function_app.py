import azure.functions as func
import logging
import datetime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import pkcs12

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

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

        # 1. GENERACIÓN RSA 4096
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

        # 2. CERTIFICADO X.509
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

        # 3. EMPAQUETADO PKCS#12
        p12_data = pkcs12.serialize_key_and_certificates(
            b"firma_autor", private_key, cert, None, serialization.BestAvailableEncryption(password)
        )

        # --- CAMBIO CLAVE: CONFIGURAR DESCARGA ---
        # Definimos el nombre del archivo basado en la cédula
        filename = f"firma_{cedula}.p12"
        
        headers = {
            # Content-Disposition indica al cliente que es un archivo adjunto para descargar
            "Content-Disposition": f"attachment; filename={filename}",
            # Content-Type específico para archivos PKCS#12
            "Content-Type": "application/x-pkcs12"
        }

        # Retornamos los bytes puros (p12_data) con los headers de descarga
        return func.HttpResponse(p12_data, headers=headers, status_code=200)

    except Exception as e:
        logging.error(f"Error: {str(e)}")
        return func.HttpResponse(f"Error técnico: {str(e)}", status_code=500)