"""Correo saliente de ClinicRD. Todo el envío de plataforma usa Resend."""

import base64
import logging
import os

import requests

from core.presentation import SOPORTE_EMAIL_PREDETERMINADO

logger = logging.getLogger(__name__)

RESEND_API_DEFAULT = 'https://api.resend.com/emails'
REMITENTE_PREDETERMINADO = 'noreply@clinicrd.com'


def _datos_respuesta(reply_to, nombre_reply):
    """Correo y nombre del Reply-To. Si no hay, responde a soporte."""
    if reply_to:
        return reply_to, (nombre_reply or reply_to)
    return (
        os.getenv('SOPORTE_EMAIL', '').strip() or SOPORTE_EMAIL_PREDETERMINADO,
        'Soporte ClinicRD',
    )


def _resend_api_key():
    return os.getenv('RESEND_API_KEY', '').strip().strip('"').strip("'")


def _resend_api_url():
    return os.getenv('RESEND_API_URL', '').strip() or RESEND_API_DEFAULT


def _config_remitente():
    remitente = (
        os.getenv('ZOHO_FROM_EMAIL', '').strip()
        or os.getenv('EMAIL_FROM', '').strip()
        or REMITENTE_PREDETERMINADO
    )
    nombre = (
        os.getenv('ZOHO_FROM_NAME', '').strip()
        or os.getenv('PLATFORM_SMTP_FROM_NAME', 'ClinicRD').strip()
        or 'ClinicRD'
    )
    return {
        'remitente': remitente,
        'nombre_remitente': nombre,
    }


def plataforma_correo_configurado():
    cfg = _config_remitente()
    return bool(cfg['remitente'] and _resend_api_key())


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
        return False, (
            'Falta RESEND_API_KEY. En Railway configure la clave de '
            'https://resend.com/api-keys'
        )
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
    logger.info('Resend aceptó el correo hacia %s', destinatario)
    return True, 'Correo enviado'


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
    """Envía correo desde ClinicRD usando solo Resend."""
    if not destinatario:
        return False, 'No hay destinatario'
    cfg = _config_remitente()
    if remitente:
        cfg = dict(cfg)
        cfg['remitente'] = remitente.strip()
        if nombre_remitente:
            cfg['nombre_remitente'] = nombre_remitente
    if not cfg['remitente']:
        return False, 'Falta ZOHO_FROM_EMAIL (p. ej. noreply@clinicrd.com).'
    return _enviar_resend(
        destinatario, asunto, html, cfg,
        adjuntos=adjuntos, reply_to=reply_to, texto=texto,
        nombre_reply=nombre_reply,
    )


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
