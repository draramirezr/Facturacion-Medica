"""Correo saliente de ClinicRD cuando el consultorio no tiene SMTP propio.

En Railway se usa Resend (API HTTPS). ZeptoMail y SMTP Zoho quedan de respaldo.
"""

import base64
import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

import requests

from core.presentation import SOPORTE_EMAIL_PREDETERMINADO
from services.tenant_mail import describir_error_smtp

logger = logging.getLogger(__name__)


def _datos_respuesta(reply_to, nombre_reply):
    """Correo y nombre del Reply-To. Si no hay, responde a soporte."""
    if reply_to:
        return reply_to, (nombre_reply or reply_to)
    return (
        os.getenv('SOPORTE_EMAIL', '').strip() or SOPORTE_EMAIL_PREDETERMINADO,
        'Soporte ClinicRD',
    )

ZEPTOMAIL_API_DEFAULT = 'https://cpaas.zoho.com/v1.1/email'
ZEPTOMAIL_SMTP_HOST = 'smtp.zeptomail.com'
ZEPTOMAIL_SMTP_USER = 'emailapikey'
RESEND_API_DEFAULT = 'https://api.resend.com/emails'


def _parse_port(default=587):
    raw = os.getenv('ZOHO_SMTP_PORT', os.getenv('PLATFORM_SMTP_PORT', str(default)))
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _resend_api_key():
    return os.getenv('RESEND_API_KEY', '').strip().strip('"').strip("'")


def _resend_api_url():
    return os.getenv('RESEND_API_URL', '').strip() or RESEND_API_DEFAULT


def _en_nube():
    return bool(
        os.getenv('RAILWAY_ENVIRONMENT')
        or os.getenv('RAILWAY_PROJECT_ID')
        or os.getenv('FLASK_ENV', '').lower() == 'production'
    )


def _zeptomail_token():
    raw = (
        os.getenv('ZEPTOMAIL_API_KEY', '').strip()
        or os.getenv('ZOHO_ZEPTOMAIL_API_KEY', '').strip()
    )
    prefijo = 'Zoho-enczapikey '
    if raw.lower().startswith(prefijo.lower()):
        raw = raw[len(prefijo):].strip()
    return raw


def _zeptomail_api_url():
    return (
        os.getenv('ZEPTOMAIL_API_URL', '').strip()
        or ZEPTOMAIL_API_DEFAULT
    )


def _config_zoho():
    """Variables de entorno del buzón Zoho / ZeptoMail de la plataforma."""
    token = _zeptomail_token()
    host_env = (
        os.getenv('ZOHO_SMTP_HOST', '').strip()
        or os.getenv('PLATFORM_SMTP_HOST', '').strip()
    )
    if not host_env and token:
        host_env = ZEPTOMAIL_SMTP_HOST
    if not host_env:
        host_env = 'smtp.zoho.com'
    password = (
        os.getenv('ZOHO_SMTP_PASSWORD', '').strip()
        or os.getenv('PLATFORM_SMTP_PASSWORD', '').strip()
    )
    if not password and token:
        password = token
    usuario = os.getenv('ZOHO_SMTP_USER', '').strip()
    if not usuario and token and host_env == ZEPTOMAIL_SMTP_HOST:
        usuario = ZEPTOMAIL_SMTP_USER
    if not usuario:
        usuario = os.getenv('EMAIL_FROM', '').strip()
    remitente = (
        os.getenv('ZOHO_FROM_EMAIL', '').strip()
        or os.getenv('EMAIL_FROM', '').strip()
        or usuario
    )
    puerto_default = 465 if host_env == ZEPTOMAIL_SMTP_HOST else 587
    return {
        'host': host_env,
        'port': _parse_port(puerto_default),
        'usuario': usuario,
        'password': password,
        'remitente': remitente,
        'nombre_remitente': (
            os.getenv('ZOHO_FROM_NAME', '').strip()
            or os.getenv('PLATFORM_SMTP_FROM_NAME', 'ClinicRD').strip()
        ),
        'usar_tls': os.getenv('ZOHO_SMTP_USE_TLS', '1').strip().lower() not in (
            '0', 'false', 'no',
        ),
    }


def plataforma_correo_configurado():
    cfg = _config_zoho()
    if not cfg['remitente']:
        return False
    if _resend_api_key():
        return True
    return bool(cfg['password'])


def _mensaje_smtp(mensaje, cfg, destinatario, reply_to):
    nombre = cfg['nombre_remitente']
    origen = f'{nombre} <{cfg["remitente"]}>' if nombre else cfg['remitente']
    if mensaje['Subject'] is None:
        mensaje['Subject'] = ''
    mensaje['From'] = origen
    mensaje['To'] = destinatario
    if reply_to:
        mensaje['Reply-To'] = reply_to


def _build_email_message(
    destinatario, asunto, html, cfg, adjuntos=None, reply_to=None, texto=None,
    nombre_reply=None,
):
    mensaje = EmailMessage()
    mensaje['Subject'] = asunto
    reply, nombre = _datos_respuesta(reply_to, nombre_reply)
    _mensaje_smtp(
        mensaje, cfg, destinatario,
        f'{nombre} <{reply}>' if nombre and nombre != reply else reply,
    )
    mensaje.set_content(
        texto or 'Este mensaje está en HTML. Ábrelo en un cliente de correo moderno.',
    )
    mensaje.add_alternative(html, subtype='html')
    for adjunto in adjuntos or []:
        nombre_archivo, contenido, mime = adjunto
        maintype, _, subtype = (mime or 'application/octet-stream').partition('/')
        mensaje.add_attachment(
            contenido,
            maintype=maintype or 'application',
            subtype=subtype or 'octet-stream',
            filename=nombre_archivo,
        )
    return mensaje


def _smtp_attempts(host, puerto):
    """Puertos/host alternativos (Railway suele bloquear 587)."""
    intentos = []
    vistos = set()

    def add(h, p, ssl_directo):
        clave = (h, p, ssl_directo)
        if clave in vistos:
            return
        vistos.add(clave)
        intentos.append(clave)

    add(host, puerto, puerto == 465)
    if puerto == 587:
        add(host, 465, True)
    if host == 'smtp.zoho.com':
        add('smtppro.zoho.com', 465, True)
        add('smtppro.zoho.com', 587, False)
    if host == ZEPTOMAIL_SMTP_HOST and puerto == 587:
        add(ZEPTOMAIL_SMTP_HOST, 465, True)
    return intentos


def _enviar_smtp(mensaje, cfg, host, puerto, ssl_directo):
    usuario = cfg['usuario'] or cfg['remitente']
    password = cfg['password']
    contexto = ssl.create_default_context()
    timeout = 35
    if ssl_directo or puerto == 465:
        with smtplib.SMTP_SSL(
            host, puerto, context=contexto, timeout=timeout,
        ) as servidor:
            servidor.login(usuario, password)
            servidor.send_message(mensaje)
        return
    with smtplib.SMTP(host, puerto, timeout=timeout) as servidor:
        if cfg['usar_tls']:
            servidor.starttls(context=contexto)
        servidor.login(usuario, password)
        servidor.send_message(mensaje)


def _enviar_zeptomail(
    destinatario, asunto, html, cfg, adjuntos=None, reply_to=None, texto=None,
    nombre_destinatario=None, nombre_reply=None,
):
    token = _zeptomail_token()
    if not token:
        return False, 'ZeptoMail no configurado'
    reply, nombre_respuesta = _datos_respuesta(reply_to, nombre_reply)
    payload = {
        'from': {
            'address': cfg['remitente'],
            'name': cfg['nombre_remitente'] or 'ClinicRD',
        },
        'to': [
            {
                'email_address': {
                    'address': destinatario,
                    'name': nombre_destinatario or destinatario,
                },
            },
        ],
        'subject': asunto,
        'htmlbody': html,
        'track_clicks': False,
        'track_opens': False,
    }
    if texto:
        payload['textbody'] = texto
    if reply:
        payload['reply_to'] = [{
            'address': reply,
            'name': nombre_respuesta,
        }]
    if adjuntos:
        payload['attachments'] = [
            {
                'name': nombre,
                'content': base64.b64encode(contenido).decode('ascii'),
                'mime_type': mime or 'application/octet-stream',
            }
            for nombre, contenido, mime in adjuntos
        ]
    try:
        respuesta = requests.post(
            _zeptomail_api_url(),
            headers={
                'Authorization': f'Zoho-enczapikey {token}',
                'Content-Type': 'application/json',
                'Accept': 'application/json',
            },
            json=payload,
            timeout=30,
        )
    except requests.RequestException as error:
        logger.error('ZeptoMail HTTP falló: %s', error, exc_info=True)
        return False, f'No se pudo contactar ZeptoMail: {error}'
    if respuesta.status_code not in (200, 201, 202):
        logger.error(
            'ZeptoMail rechazó el envío: %s %s',
            respuesta.status_code,
            respuesta.text[:500],
        )
        return False, (
            'ZeptoMail no aceptó el correo. Verifique dominio y remitente '
            f'noreply@clinicrd.com ({respuesta.status_code}).'
        )
    return True, 'Correo enviado'


def _from_resend(cfg):
    nombre = (cfg.get('nombre_remitente') or 'ClinicRD').strip()
    correo = (cfg.get('remitente') or '').strip()
    if nombre and correo:
        return f'{nombre} <{correo}>'
    return correo


def _detalle_error_resend(respuesta):
    mensaje = ''
    try:
        cuerpo = respuesta.json()
        if isinstance(cuerpo, dict):
            mensaje = (
                cuerpo.get('message')
                or cuerpo.get('error')
                or ''
            )
            if isinstance(mensaje, dict):
                mensaje = mensaje.get('message') or str(mensaje)
    except ValueError:
        mensaje = (respuesta.text or '')[:300]
    mensaje = str(mensaje or '').strip()
    codigo = respuesta.status_code
    if codigo == 429:
        return (
            'Resend alcanzó el límite de envíos del plan. '
            'Espere a que se reinicie la cuota o suba de plan.'
        )
    if codigo in (401, 403):
        return (
            'Resend rechazó la clave o el remitente. '
            'Verifique RESEND_API_KEY y que clinicrd.com esté verificado.'
        )
    if mensaje:
        return f'Resend no aceptó el correo ({codigo}): {mensaje}'
    return f'Resend no aceptó el correo ({codigo}).'


def _enviar_resend(
    destinatario, asunto, html, cfg, adjuntos=None, reply_to=None, texto=None,
    nombre_reply=None,
):
    clave = _resend_api_key()
    if not clave:
        return False, 'Resend no configurado'
    reply, nombre_respuesta = _datos_respuesta(reply_to, nombre_reply)
    payload = {
        'from': _from_resend(cfg),
        'to': [destinatario],
        'subject': asunto or '',
        'html': html,
    }
    if texto:
        payload['text'] = texto
    if reply:
        payload['reply_to'] = (
            f'{nombre_respuesta} <{reply}>'
            if nombre_respuesta and nombre_respuesta != reply
            else reply
        )
    if adjuntos:
        payload['attachments'] = [
            {
                'filename': nombre,
                'content': base64.b64encode(contenido).decode('ascii'),
            }
            for nombre, contenido, _mime in adjuntos
        ]
    try:
        respuesta = requests.post(
            _resend_api_url(),
            headers={
                'Authorization': f'Bearer {clave}',
                'Content-Type': 'application/json',
            },
            json=payload,
            timeout=30,
        )
    except requests.RequestException as error:
        logger.error('Resend HTTP falló: %s', error, exc_info=True)
        return False, f'No se pudo contactar Resend: {error}'
    if respuesta.status_code not in (200, 201):
        logger.error(
            'Resend rechazó el envío: %s %s',
            respuesta.status_code,
            respuesta.text[:500],
        )
        return False, _detalle_error_resend(respuesta)
    return True, 'Correo enviado'


def _preferir_resend():
    modo = os.getenv('PLATFORM_MAIL_MODE', '').strip().lower()
    if modo == 'resend':
        return True
    if modo in ('smtp', 'api', 'zeptomail'):
        return False
    return bool(_resend_api_key())


def _preferir_api():
    modo = os.getenv('PLATFORM_MAIL_MODE', '').strip().lower()
    if modo == 'api':
        return True
    if modo == 'smtp':
        return False
    # En Railway / nube: API evita bloqueo SMTP saliente.
    if _zeptomail_token() and (
        os.getenv('RAILWAY_ENVIRONMENT')
        or os.getenv('RAILWAY_PROJECT_ID')
        or os.getenv('FLASK_ENV', '').lower() == 'production'
    ):
        return True
    return bool(_zeptomail_token()) and not os.getenv('ZOHO_SMTP_PASSWORD')


def enviar_correo_plataforma(
    destinatario,
    asunto,
    html,
    adjuntos=None,
    reply_to=None,
    texto=None,
    nombre_destinatario=None,
    nombre_reply=None,
    remitente=None,
    nombre_remitente=None,
):
    """Envía correo desde ClinicRD (Resend, ZeptoMail API o SMTP Zoho)."""
    if not destinatario:
        return False, 'No hay destinatario'
    cfg = _config_zoho()
    if remitente:
        cfg = dict(cfg)
        cfg['remitente'] = remitente.strip()
        if nombre_remitente:
            cfg['nombre_remitente'] = nombre_remitente
    if not cfg['remitente']:
        return False, (
            'Falta ZOHO_FROM_EMAIL (p. ej. noreply@clinicrd.com).'
        )

    modo = os.getenv('PLATFORM_MAIL_MODE', '').strip().lower()
    clave_resend = _resend_api_key()
    detalle_resend = None
    if clave_resend and _preferir_resend():
        ok, detalle = _enviar_resend(
            destinatario, asunto, html, cfg,
            adjuntos=adjuntos, reply_to=reply_to, texto=texto,
            nombre_reply=nombre_reply,
        )
        if ok:
            return True, detalle
        detalle_resend = detalle
        if modo == 'resend':
            return False, detalle
        logger.warning('Resend falló; se intenta el respaldo: %s', detalle)

    token = _zeptomail_token()
    detalle_zepto = None
    if token and modo != 'smtp' and (_preferir_api() or not cfg['password']):
        ok, detalle = _enviar_zeptomail(
            destinatario, asunto, html, cfg,
            adjuntos=adjuntos, reply_to=reply_to, texto=texto,
            nombre_destinatario=nombre_destinatario,
            nombre_reply=nombre_reply,
        )
        if ok:
            return True, detalle
        detalle_zepto = detalle

    password_smtp = (
        os.getenv('ZOHO_SMTP_PASSWORD', '').strip()
        or os.getenv('PLATFORM_SMTP_PASSWORD', '').strip()
    )
    if not password_smtp:
        return False, detalle_resend or detalle_zepto or (
            'En Railway configure RESEND_API_KEY (recomendado) o '
            'ZEPTOMAIL_API_KEY / ZOHO_SMTP_PASSWORD. '
            'El SMTP directo suele quedar bloqueado.'
        )

    # En Railway el SMTP de ZeptoMail suele agotar el tiempo.
    if (
        _en_nube()
        and cfg['host'] == ZEPTOMAIL_SMTP_HOST
        and modo != 'smtp'
    ):
        return False, detalle_resend or detalle_zepto or (
            'En Railway configure RESEND_API_KEY. '
            'El SMTP de ZeptoMail suele quedar bloqueado.'
        )

    try:
        mensaje = _build_email_message(
            destinatario, asunto, html, cfg,
            adjuntos=adjuntos, reply_to=reply_to, texto=texto,
            nombre_reply=nombre_reply,
        )
    except Exception as error:
        logger.error('No se pudo armar el correo de plataforma: %s', error, exc_info=True)
        return False, 'No se pudo preparar el correo.'
    ultimo_error = None
    for host, puerto, ssl_directo in _smtp_attempts(cfg['host'], cfg['port']):
        try:
            _enviar_smtp(mensaje, cfg, host, puerto, ssl_directo)
            return True, 'Correo enviado'
        except Exception as error:
            ultimo_error = error
            logger.warning(
                'SMTP plataforma falló %s:%s ssl=%s: %s',
                host, puerto, ssl_directo, error,
            )

    if token and modo != 'smtp' and not detalle_zepto:
        ok, detalle = _enviar_zeptomail(
            destinatario, asunto, html, cfg,
            adjuntos=adjuntos, reply_to=reply_to, texto=texto,
            nombre_destinatario=nombre_destinatario,
            nombre_reply=nombre_reply,
        )
        if ok:
            return True, detalle
        detalle_zepto = detalle

    detalle = describir_error_smtp(ultimo_error) if ultimo_error else 'Error SMTP'
    if 'espera' in detalle.lower() or 'bloqueada' in detalle.lower():
        detalle += (
            ' En Railway use Resend: variable RESEND_API_KEY '
            'desde https://resend.com/api-keys'
        )
    return False, detalle_resend or detalle_zepto or detalle


def enviar_desde_soporte(
    destinatario, asunto, html, texto=None, nombre_destinatario=None,
):
    """Correos de cuenta: salen de soporte@clinicrd.com."""
    remitente = (
        os.getenv('SOPORTE_EMAIL', '').strip() or SOPORTE_EMAIL_PREDETERMINADO
    )
    return enviar_correo_plataforma(
        destinatario,
        asunto,
        html,
        texto=texto,
        remitente=remitente,
        nombre_remitente='Soporte ClinicRD',
        nombre_destinatario=nombre_destinatario or destinatario,
        reply_to=remitente,
        nombre_reply='Soporte ClinicRD',
    )
