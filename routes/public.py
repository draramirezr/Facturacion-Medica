"""Landing, reporte CSP y redirecciones públicas."""

import logging
import os
import re
from datetime import datetime

from flask import Response, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from markupsafe import escape

from core.extensions import csrf
from auth.helpers import usuario_es_dueno_software
from core.config import url_publica_base
from core.presentation import datos_seo, obtener_soporte, SEO_PAGINAS
from core.security import rate_limit
from routes.support import (
    error_nombre_persona,
    sanitize_input,
    validate_digits,
    validate_email,
)
from services.platform import registrar_vista_pagina
from services.tipo_cambio import catalogo_precios

logger = logging.getLogger(__name__)


@csrf.exempt
@rate_limit(max_requests=120, window=60)
def receive_csp_report():
    payload = request.get_json(silent=True) or {}
    report = payload.get('csp-report', payload)
    if isinstance(report, dict):
        directive = report.get('effective-directive') or report.get('violated-directive')
        blocked = report.get('blocked-uri')
        document = report.get('document-uri')
        if directive or blocked or document:
            logger.info(
                'CSP report: directive=%s blocked=%s document=%s',
                directive,
                blocked,
                document,
            )
    return '', 204


def index():
    registrar_vista_pagina('index')
    return render_template(
        'inicio.html',
        current_year=datetime.now().year,
        precios=catalogo_precios(),
    )


def redirects():
    destinos = {
        '/contact': '/#contacto',
        '/about': '/#beneficios',
        '/services': '/#beneficios',
        '/request-appointment': '/#contacto',
        '/emr': '/historia-clinica',
        '/expediente-clinico': '/historia-clinica',
        '/pacientes': '/gestion-de-pacientes',
        '/software-consultorio': '/software-para-consultorios',
        '/software-para-consultorio': '/software-para-consultorios',
        '/software-centro-medico': '/software-para-clinicas',
        '/software-clinica': '/software-para-clinicas',
        '/software-para-clinica': '/software-para-clinicas',
        '/software-para-medicos': '/software-medico',
    }
    return redirect(destinos.get(request.path, '/'), code=301)


def robots_txt():
    base = (url_publica_base() or 'https://www.clinicrd.com').rstrip('/')
    cuerpo = (
        'User-agent: Googlebot\n'
        'Allow: /\n'
        'Allow: /static/\n'
        '\n'
        'User-agent: Googlebot-Image\n'
        'Allow: /static/\n'
        '\n'
        'User-agent: Bingbot\n'
        'Allow: /\n'
        '\n'
        'User-agent: *\n'
        'Allow: /\n'
        'Allow: /static/\n'
        'Disallow: /login\n'
        'Disallow: /registro\n'
        'Disallow: /recuperar-password\n'
        'Disallow: /solicitar-recuperacion\n'
        'Disallow: /facturacion\n'
        'Disallow: /admin\n'
        'Disallow: /ayuda\n'
        'Disallow: /api/\n'
        'Disallow: /mi-cuenta\n'
        'Disallow: /perfil\n'
        'Disallow: /turnos\n'
        'Disallow: /agendar\n'
        f'\nHost: {base.replace("https://", "").replace("http://", "")}\n'
        f'Sitemap: {base}/sitemap.xml\n'
    )
    return Response(cuerpo, mimetype='text/plain; charset=utf-8')


def sitemap_xml():
    base = (url_publica_base() or 'https://www.clinicrd.com').rstrip('/')
    hoy = datetime.now().date().isoformat()
    urls = []
    for pagina in SEO_PAGINAS.values():
        loc = f"{base}{pagina['path']}"
        extra = ''
        if pagina['path'] == '/':
            extra = (
                '    <image:image>\n'
                f'      <image:loc>{base}/static/img/logo.png</image:loc>\n'
                '      <image:title>ClinicRD</image:title>\n'
                '      <image:caption>Software médico y facturación e-CF en República Dominicana</image:caption>\n'
                '    </image:image>\n'
            )
        urls.append(
            '  <url>\n'
            f'    <loc>{loc}</loc>\n'
            f'    <lastmod>{hoy}</lastmod>\n'
            f'    <changefreq>{pagina["frecuencia"]}</changefreq>\n'
            f'    <priority>{pagina["prioridad"]}</priority>\n'
            + extra
            + '  </url>\n'
        )
    cuerpo = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"\n'
        '        xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">\n'
        + ''.join(urls)
        + '</urlset>\n'
    )
    return Response(cuerpo, mimetype='application/xml; charset=utf-8')


def pagina_seo(clave_seo):
    if clave_seo not in SEO_PAGINAS or clave_seo == 'inicio':
        return redirect(url_for('index'))
    registrar_vista_pagina(clave_seo)
    return render_template(
        'seo_pagina.html',
        current_year=datetime.now().year,
        seo=datos_seo(clave_seo),
    )


@rate_limit(max_requests=5, window=300)
def enviar_contacto():
    """Recibir un mensaje público y enviarlo al correo de soporte."""
    if request.method == 'GET':
        return redirect(url_for('index', _anchor='contacto'))
    nombre = re.sub(r'\s+', ' ', sanitize_input(request.form.get('nombre', ''), 100)).strip()
    email = (request.form.get('email') or '').strip().lower()
    telefono = re.sub(r'\D', '', request.form.get('telefono', '') or '')
    mensaje = sanitize_input(request.form.get('mensaje', ''), 2000)
    if not all((nombre, email, telefono, mensaje)):
        flash('Completa nombre, correo, teléfono y mensaje para escribirnos.', 'error')
        return redirect(url_for('index', _anchor='contacto'))
    error_nombre = error_nombre_persona(nombre)
    if error_nombre:
        flash(error_nombre, 'error')
        return redirect(url_for('index', _anchor='contacto'))
    if not validate_email(email):
        flash('Ingresa un correo electrónico válido.', 'error')
        return redirect(url_for('index', _anchor='contacto'))
    if not validate_digits(telefono, 10):
        flash('El teléfono debe tener 10 números, sin letras ni signos.', 'error')
        return redirect(url_for('index', _anchor='contacto'))
    soporte = obtener_soporte()
    from services.email_content import correo_acuse_contacto
    from services.platform_mail import (
        enviar_correo_plataforma,
        enviar_desde_soporte,
        plataforma_correo_configurado,
    )

    if not plataforma_correo_configurado():
        logger.warning('Contacto de %s no enviado: falta correo de plataforma', email)
        flash(
            f'Ahora mismo no se pudo enviar el correo. Escríbenos a '
            f'{soporte["email"]} o llama al {soporte["telefono"]}.',
            'error',
        )
        return redirect(url_for('index', _anchor='contacto'))
    destino = soporte['email']
    cuerpo = (
        f'<p>Nuevo mensaje desde el formulario de clinicrd.com.</p>'
        f'<p><strong>Nombre:</strong> {escape(nombre)}</p>'
        f'<p><strong>Correo:</strong> {escape(email)}</p>'
        f'<p><strong>Teléfono:</strong> {escape(telefono)}</p>'
        f'<p><strong>Mensaje:</strong></p>'
        f'<p>{escape(mensaje).replace(chr(10), "<br>")}</p>'
        f'<p>Responda a este correo para escribirle a {escape(email)}.</p>'
    )
    texto = (
        'Nuevo mensaje desde el formulario de clinicrd.com.\n\n'
        f'Nombre: {nombre}\n'
        f'Correo: {email}\n'
        f'Teléfono: {telefono}\n\n'
        f'{mensaje}\n'
    )
    ok, detalle = enviar_correo_plataforma(
        destino,
        f'Contacto ClinicRD · {nombre}',
        cuerpo,
        texto=texto,
        reply_to=email,
        nombre_destinatario='Soporte ClinicRD',
        nombre_reply=nombre,
    )
    logger.info('Contacto de %s hacia %s: %s', email, destino, 'ok' if ok else detalle)
    if ok:
        asunto_acuse, texto_acuse, html_acuse = correo_acuse_contacto(nombre)
        acuse_ok, acuse_detalle = enviar_desde_soporte(
            email,
            asunto_acuse,
            html_acuse,
            texto=texto_acuse,
            nombre_destinatario=nombre,
        )
        logger.info(
            'Acuse de contacto hacia %s: %s',
            email,
            'ok' if acuse_ok else acuse_detalle,
        )
        if acuse_ok:
            flash(
                'Recibimos tu mensaje. Te enviamos un correo de confirmación. '
                'Te contactaremos en un plazo de 24 horas.',
                'success',
            )
        else:
            logger.error('Error enviando acuse de contacto: %s', acuse_detalle)
            flash(
                'Recibimos tu mensaje. Te contactaremos en un plazo de 24 horas.',
                'success',
            )
    else:
        logger.error('Error enviando contacto: %s', detalle)
        flash(
            f'No se pudo enviar el mensaje. Escríbenos a {soporte["email"]} '
            f'o llama al {soporte["telefono"]}.',
            'error',
        )
    return redirect(url_for('index', _anchor='contacto'))


@login_required
def centro_ayuda():
    """Manual del consultorio. El dueño del software no lo necesita."""
    if usuario_es_dueno_software(current_user):
        return redirect(url_for('admin_empresas'))
    destino = (obtener_soporte() or {}).get('manual_url') or ''
    if destino:
        return redirect(destino)
    return render_template('ayuda.html')


def register_public_routes(app):
    app.add_url_rule(
        '/api/csp-report',
        'receive_csp_report',
        receive_csp_report,
        methods=['POST'],
    )
    app.add_url_rule('/', 'index', index)
    app.add_url_rule('/robots.txt', 'robots_txt', robots_txt)
    app.add_url_rule('/sitemap.xml', 'sitemap_xml', sitemap_xml)
    for clave, meta in SEO_PAGINAS.items():
        if clave == 'inicio':
            continue
        app.add_url_rule(
            meta['path'],
            f'pagina_seo_{clave.replace("-", "_")}',
            pagina_seo,
            defaults={'clave_seo': clave},
        )
    app.add_url_rule(
        '/contacto',
        'enviar_contacto',
        enviar_contacto,
        methods=['GET', 'POST'],
    )
    app.add_url_rule('/ayuda', 'centro_ayuda', centro_ayuda)
    for path in (
        '/services', '/about', '/contact', '/request-appointment',
        '/emr', '/expediente-clinico', '/pacientes',
        '/software-consultorio', '/software-para-consultorio',
        '/software-centro-medico', '/software-clinica', '/software-para-clinica',
        '/software-para-medicos',
    ):
        app.add_url_rule(path, 'redirects', redirects)
