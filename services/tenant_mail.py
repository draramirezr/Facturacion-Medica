"""Correo saliente del consultorio. El envío real usa Resend de la plataforma."""

import logging
import smtplib

from flask import current_app

from core.database import execute_query, execute_update

logger = logging.getLogger(__name__)

COLUMNAS_SMTP = {
    'smtp_host': 'VARCHAR(255) NULL',
    'smtp_port': 'INT NULL',
    'smtp_usuario': 'VARCHAR(255) NULL',
    'smtp_password_cifrado': 'TEXT NULL',
    'smtp_remitente': 'VARCHAR(255) NULL',
    'smtp_nombre_remitente': 'VARCHAR(150) NULL',
    'smtp_usar_tls': 'TINYINT(1) NOT NULL DEFAULT 1',
}


def _fernet():
    from cryptography.fernet import Fernet
    import base64
    import hashlib

    secreto = str(current_app.secret_key).encode('utf-8')
    clave = base64.urlsafe_b64encode(hashlib.sha256(secreto).digest())
    return Fernet(clave)


def cifrar_smtp_password(texto):
    if not texto:
        return None
    return _fernet().encrypt(texto.encode('utf-8')).decode('ascii')


def descifrar_smtp_password(token):
    if not token:
        return None
    from cryptography.fernet import InvalidToken

    try:
        return _fernet().decrypt(token.encode('ascii')).decode('utf-8')
    except (InvalidToken, ValueError, TypeError):
        return None


def asegurar_esquema_correo():
    for nombre, definicion in COLUMNAS_SMTP.items():
        existe = execute_query(
            f"SHOW COLUMNS FROM empresas LIKE '{nombre}'"
        )
        if existe:
            continue
        execute_update(
            f'ALTER TABLE empresas ADD COLUMN `{nombre}` {definicion}'
        )


def smtp_consultorio_tiene_datos(empresa):
    """Host y remitente guardados (puede faltar contraseña)."""
    empresa = empresa or {}
    return bool(
        (empresa.get('smtp_host') or '').strip()
        and (empresa.get('smtp_remitente') or '').strip()
    )


def smtp_consultorio_listo(empresa):
    """SMTP completo: el consultorio envía solo desde su cuenta."""
    return smtp_consultorio_tiene_datos(empresa) and bool(
        empresa.get('smtp_password_cifrado')
    )


def resumen_correo_empresa(empresa):
    empresa = empresa or {}
    return {
        'configurado': smtp_consultorio_tiene_datos(empresa),
        'listo_para_enviar': smtp_consultorio_listo(empresa),
        'smtp_host': empresa.get('smtp_host') or '',
        'smtp_port': empresa.get('smtp_port') or 587,
        'smtp_usuario': empresa.get('smtp_usuario') or '',
        'smtp_remitente': empresa.get('smtp_remitente') or empresa.get('email') or '',
        'smtp_nombre_remitente': empresa.get('smtp_nombre_remitente') or empresa.get('nombre') or '',
        'smtp_usar_tls': int(empresa.get('smtp_usar_tls') if empresa.get('smtp_usar_tls') is not None else 1),
        'tiene_password': bool(empresa.get('smtp_password_cifrado')),
    }


def describir_error_smtp(error):
    """Mensaje legible para el usuario (sin traceback)."""
    if isinstance(error, smtplib.SMTPAuthenticationError):
        return (
            'Usuario o contraseña SMTP incorrectos. '
            'En Gmail use contraseña de aplicación. En Outlook/Hotmail, '
            'el usuario debe ser el correo completo; si sigue fallando, '
            'cree una contraseña de aplicación en la cuenta Microsoft.'
        )
    if isinstance(error, (TimeoutError,)):
        return (
            'Tiempo de espera agotado al conectar al servidor SMTP. '
            'En servidores en la nube (Railway) el puerto 587 suele estar bloqueado; '
            'use Resend (RESEND_API_KEY) o pruebe ZOHO_SMTP_PORT=465.'
        )
    if isinstance(error, OSError):
        errno = getattr(error, 'errno', None)
        texto = str(error).lower()
        if errno in (101, 51, 113) or 'unreachable' in texto or 'network' in texto:
            return (
                'No se puede abrir conexión SMTP desde este servidor '
                '(red bloqueada o sin salida al puerto de correo). '
                'En hosting en la nube (p. ej. Railway) suele estar bloqueado '
                'el SMTP directo a Gmail; pruebe desde su PC en local o use '
                'el correo Zoho configurado en la plataforma.'
            )
    mensaje = str(error).strip()
    if 'timed out' in mensaje.lower():
        return (
            'Tiempo de espera agotado al conectar al servidor SMTP. '
            'Revise host y puerto.'
        )
    if '535' in mensaje or 'authentication' in mensaje.lower():
        return (
            'Usuario o contraseña SMTP incorrectos. '
            'En Gmail use contraseña de aplicación.'
        )
    return f'No se pudo enviar el correo: {mensaje or "error SMTP"}'


def guardar_correo_empresa(tenant_id, datos, password_nueva=None):
    asegurar_esquema_correo()
    password_sql = ''
    params = [
        datos.get('smtp_host') or None,
        datos.get('smtp_port') or 587,
        datos.get('smtp_usuario') or None,
        datos.get('smtp_remitente') or None,
        datos.get('smtp_nombre_remitente') or None,
        1 if datos.get('smtp_usar_tls') else 0,
    ]
    if password_nueva:
        password_sql = ', smtp_password_cifrado=%s'
        params.append(cifrar_smtp_password(password_nueva))
    params.append(tenant_id)
    execute_update(
        f'''
        UPDATE empresas SET
            smtp_host=%s, smtp_port=%s, smtp_usuario=%s,
            smtp_remitente=%s, smtp_nombre_remitente=%s, smtp_usar_tls=%s
            {password_sql}
        WHERE id=%s
        ''',
        tuple(params),
    )


def enviar_correo_consultorio(
    tenant_id,
    destinatario,
    asunto,
    html,
    adjuntos=None,
    fallback_plataforma=None,
    texto=None,
):
    """Envía el correo del consultorio por Resend (plataforma ClinicRD)."""
    if not destinatario:
        return False, 'No hay destinatario'
    reply_to = None
    nombre_reply = None
    if tenant_id:
        asegurar_esquema_correo()
        empresa = execute_query(
            'SELECT * FROM empresas WHERE id=%s',
            (tenant_id,),
        ) or {}
        reply_to = (
            (empresa.get('smtp_remitente') or '').strip()
            or (empresa.get('email') or '').strip()
            or None
        )
        nombre_reply = (
            (empresa.get('smtp_nombre_remitente') or '').strip()
            or (empresa.get('nombre') or '').strip()
            or None
        )
    from services.platform_mail import enviar_correo_plataforma
    return enviar_correo_plataforma(
        destinatario,
        asunto,
        html,
        adjuntos=adjuntos,
        texto=texto,
        reply_to=reply_to,
        nombre_reply=nombre_reply,
    )


def notificar_paciente(tenant_id, paciente_id, asunto, html, texto=None):
    paciente = execute_query(
        'SELECT email, nombre FROM pacientes WHERE id=%s AND tenant_id=%s',
        (paciente_id, tenant_id),
    )
    correo = (paciente or {}).get('email') or ''
    if '@' not in correo:
        return False, 'El paciente no tiene correo'
    return enviar_correo_consultorio(
        tenant_id, correo.strip(), asunto, html, texto=texto,
    )
