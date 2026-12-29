"""Rutas del dueño de ClinicRD: demos, facturas y alertas."""

from calendar import monthrange
from datetime import date, timedelta
from functools import wraps

from flask import flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required

from auth.helpers import usuario_es_dueno_software
from core.security import rate_limit
from routes.support import (
    sanitize_input,
    validar_nombre_empresa,
    validate_digits,
    validate_email,
)
from services.tipo_cambio import PLAN_USD, catalogo_precios
from services.plan_upgrades import (
    UPGRADE_GRACIA_DIAS,
    contar_upgrades_pendientes,
    listar_upgrades_pendientes,
)
from services.platform import (
    DEMO_DIAS,
    MAX_LICENCIAS_ADICIONALES,
    PLAN_LICENCIAS,
    PLAN_NOMBRES,
    licencias_adicionales_cobrables,
    monto_suscripcion_dop,
    activar_demo_solicitud,
    actualizar_factura_plataforma,
    alertas_licencias,
    asegurar_tablas_plataforma,
    cambiar_estado_factura_plataforma,
    crear_factura_plataforma,
    dar_de_alta_empresa,
    descartar_solicitud_demo,
    empresas_pendientes_pago,
    enviar_factura_plataforma_por_correo,
    generar_pdf_factura_plataforma,
    habilitar_demo_empresa,
    obtener_factura_plataforma,
    listar_empresas_activas,
    listar_solicitudes_demo,
    registrar_solicitud_demo,
    resumen_dashboard_plataforma,
    resumen_facturacion_plataforma,
    resumen_visitas_pagina,
)


def _solo_dueno(func):
    @wraps(func)
    @login_required
    def wrapper(*args, **kwargs):
        if not usuario_es_dueno_software(current_user):
            flash('Solo el dueño de ClinicRD puede usar esta función.', 'error')
            return redirect(url_for('admin_empresas'))
        asegurar_tablas_plataforma()
        return func(*args, **kwargs)

    return wrapper


def _periodo_mes_facturacion(hoy=None):
    """Mes calendario completo: del día 1 al último día."""
    hoy = hoy or date.today()
    inicio = hoy.replace(day=1)
    fin = hoy.replace(day=monthrange(hoy.year, hoy.month)[1])
    return inicio, fin


def _empresas_para_factura(empresas):
    preparadas = []
    for empresa in empresas:
        plan = empresa.get('plan') or 'basico'
        licencias = int(empresa.get('licencias_totales') or PLAN_LICENCIAS.get(plan, 1))
        item = dict(empresa)
        item['plan'] = plan
        item['licencias_totales'] = licencias
        item['licencias_adicionales'] = licencias_adicionales_cobrables(plan, licencias)
        preparadas.append(item)
    return preparadas


def _valores_factura_nueva(empresa, precios, hoy=None):
    hoy = hoy or date.today()
    inicio, fin = _periodo_mes_facturacion(hoy)
    plan = (empresa or {}).get('plan') or 'basico'
    licencias = int(
        (empresa or {}).get('licencias_totales') or PLAN_LICENCIAS.get(plan, 1)
    )
    extras = licencias_adicionales_cobrables(plan, licencias)
    monto = monto_suscripcion_dop(plan, licencias)
    if monto is None:
        monto = (precios.get('planes') or {}).get(plan, {}).get('dop')
    return {
        'fecha': hoy.isoformat(),
        'periodo_inicio': inicio.isoformat(),
        'periodo_fin': fin.isoformat(),
        'plan': plan,
        'licencias': PLAN_LICENCIAS.get(plan, 1) + extras,
        'licencias_adicionales': extras,
        'monto': '' if monto is None else format(monto, 'f'),
        'notas': '',
    }


def _licencias_desde_formulario_factura(plan):
    incluidas = PLAN_LICENCIAS.get(plan, 1)
    extras = 0
    if plan != 'basico':
        crudo = request.form.get('licencias_adicionales')
        if crudo is None or str(crudo).strip() == '':
            if request.form.get('licencias'):
                extras = max(0, int(request.form.get('licencias')) - incluidas)
        else:
            extras = int(crudo)
        extras = max(0, min(extras, MAX_LICENCIAS_ADICIONALES))
    return incluidas + extras, extras


def _monto_desde_formulario_factura(plan, licencias):
    monto_escrito = (request.form.get('monto') or '').strip()
    if monto_escrito:
        return float(monto_escrito)
    monto = monto_suscripcion_dop(plan, licencias)
    if monto is None:
        raise ValueError('No hay tasa para calcular el monto')
    return float(monto)


@rate_limit(max_requests=5, window=300)
def solicitar_demo():
    if request.method == 'GET':
        return redirect(url_for('index', _anchor='contacto'))
    asegurar_tablas_plataforma()
    nombre = sanitize_input(request.form.get('nombre', ''), 100)
    email = request.form.get('email', '').strip().lower()
    telefono = sanitize_input(request.form.get('telefono', ''), 20)
    nombre_empresa = sanitize_input(request.form.get('nombre_empresa', ''), 255)
    tipo_empresa = request.form.get('tipo_empresa', 'medico').strip()
    mensaje = sanitize_input(request.form.get('mensaje', ''), 1000)
    if not all((nombre, email, telefono, nombre_empresa)):
        flash('Completa nombre, correo, teléfono y empresa para solicitar el demo.', 'error')
        return redirect(url_for('index', _anchor='contacto'))
    if not validate_email(email):
        flash('Ingresa un correo electrónico válido.', 'error')
        return redirect(url_for('index', _anchor='contacto'))
    error_nombre_empresa = validar_nombre_empresa(nombre_empresa)
    if error_nombre_empresa:
        flash(error_nombre_empresa, 'error')
        return redirect(url_for('index', _anchor='contacto'))
    if not validate_digits(telefono, 10):
        flash('El teléfono debe tener 10 números.', 'error')
        return redirect(url_for('index', _anchor='contacto'))
    if tipo_empresa not in ('medico', 'centro_salud'):
        tipo_empresa = 'medico'
    registrar_solicitud_demo({
        'nombre': nombre,
        'email': email,
        'telefono': telefono,
        'nombre_empresa': nombre_empresa,
        'tipo_empresa': tipo_empresa,
        'mensaje': mensaje,
    })
    flash(
        'Recibimos tu solicitud de demo. Te contactamos para activar 7 días.',
        'success',
    )
    return redirect(url_for('index', _anchor='contacto'))


@_solo_dueno
def plataforma_dashboard():
    return render_template(
        'admin/plataforma/dashboard.html',
        resumen=resumen_dashboard_plataforma(),
    )


@_solo_dueno
def plataforma_alertas():
    return render_template(
        'admin/plataforma/alertas.html',
        alertas=alertas_licencias(),
        demo_dias=DEMO_DIAS,
    )


@_solo_dueno
def plataforma_upgrades():
    return render_template(
        'admin/plataforma/upgrades.html',
        solicitudes=listar_upgrades_pendientes(),
        gracia_dias=UPGRADE_GRACIA_DIAS,
    )


@_solo_dueno
def plataforma_demos():
    estado = request.args.get('estado', '').strip()
    return render_template(
        'admin/plataforma/demos.html',
        solicitudes=listar_solicitudes_demo(estado or None),
        estado=estado,
        demo_dias=DEMO_DIAS,
    )


@_solo_dueno
def plataforma_demo_activar(solicitud_id):
    try:
        resultado = activar_demo_solicitud(solicitud_id)
    except Exception:
        flash('No se pudo activar el demo. Revisa si el correo o la empresa ya existen.', 'error')
        return redirect(url_for('plataforma_demos'))
    if not resultado:
        flash('Esa solicitud ya no está pendiente.', 'error')
        return redirect(url_for('plataforma_demos'))
    if resultado.get('clave'):
        flash(
            f"Demo de {DEMO_DIAS} días activo. Usuario {resultado['email']} "
            f"clave temporal {resultado['clave']}",
            'success',
        )
    else:
        flash(
            f"Demo de {DEMO_DIAS} días reactivado para {resultado['email']}.",
            'success',
        )
    return redirect(url_for('plataforma_demos'))


@_solo_dueno
def plataforma_demo_descartar(solicitud_id):
    descartar_solicitud_demo(solicitud_id)
    flash('Solicitud descartada.', 'info')
    return redirect(url_for('plataforma_demos'))


@_solo_dueno
def plataforma_empresa_demo(empresa_id):
    if habilitar_demo_empresa(empresa_id):
        flash(f'Demo de {DEMO_DIAS} días habilitado para esa empresa.', 'success')
    else:
        flash('Empresa no encontrada.', 'error')
    return redirect(request.referrer or url_for('admin_empresas'))


@_solo_dueno
def plataforma_empresa_alta(empresa_id):
    from core.database import execute_query
    empresa = execute_query('SELECT * FROM empresas WHERE id=%s', (empresa_id,))
    if not empresa:
        flash('Empresa no encontrada.', 'error')
        return redirect(url_for('admin_empresas'))
    if request.method == 'GET':
        return render_template(
            'admin/plataforma/alta.html',
            empresa=empresa,
            precios=catalogo_precios(),
            licencias=PLAN_LICENCIAS,
        )
    plan = request.form.get('plan', empresa.get('plan') or 'basico').strip()
    if plan not in PLAN_USD:
        flash('Selecciona un plan válido.', 'error')
        return redirect(url_for('plataforma_empresa_alta', empresa_id=empresa_id))
    from services.plan_features import error_plan_para_tipo
    error_plan = error_plan_para_tipo(empresa.get('tipo_empresa'), plan)
    if error_plan:
        flash(error_plan, 'error')
        return redirect(url_for('plataforma_empresa_alta', empresa_id=empresa_id))
    meses = 12 if request.form.get('meses') == '12' else 1
    crear_factura = request.form.get('crear_factura') == '1'
    resultado = dar_de_alta_empresa(
        empresa_id,
        plan=plan,
        meses=meses,
        crear_factura=crear_factura,
        creado_por=current_user.id,
    )
    if not resultado:
        flash(
            'No se pudo dar de alta. Revise el plan o la tasa de compra del Banco Central.',
            'error',
        )
        return redirect(url_for('admin_empresas'))
    flash(
        f"{empresa['nombre']} quedó de alta hasta {resultado['fecha_fin']}.",
        'success',
    )
    if resultado.get('factura_id'):
        return redirect(url_for('plataforma_facturas'))
    return redirect(url_for('admin_empresas'))


@_solo_dueno
def plataforma_facturas():
    filtros = {
        'estado': request.args.get('estado', '').strip(),
        'desde': request.args.get('desde', '').strip(),
        'hasta': request.args.get('hasta', '').strip(),
        'empresa_id': request.args.get('empresa_id', type=int),
    }
    facturas, resumen = resumen_facturacion_plataforma({
        key: value for key, value in filtros.items() if value
    })
    return render_template(
        'admin/plataforma/facturas.html',
        facturas=facturas,
        resumen=resumen,
        filtros=filtros,
        precios=catalogo_precios(),
    )


@_solo_dueno
def plataforma_factura_nueva():
    empresas = _empresas_para_factura(listar_empresas_activas())
    precios = catalogo_precios()
    if request.method == 'GET':
        empresa_id = request.args.get('empresa_id', type=int)
        empresa = next((item for item in empresas if item['id'] == empresa_id), None)
        valores = _valores_factura_nueva(empresa, precios)
        return render_template(
            'admin/plataforma/factura_form.html',
            empresas=empresas,
            empresa_id=empresa_id,
            valores=valores,
            precios=precios,
            plan_licencias=PLAN_LICENCIAS,
            plan_nombres=PLAN_NOMBRES,
            max_licencias_adicionales=max(
                MAX_LICENCIAS_ADICIONALES,
                valores['licencias_adicionales'],
            ),
        )
    empresa_id = request.form.get('empresa_id', type=int)
    plan = request.form.get('plan', 'basico').strip()
    if plan not in PLAN_USD or not empresa_id:
        flash('Selecciona una empresa y un plan válidos.', 'error')
        return redirect(url_for('plataforma_factura_nueva'))
    try:
        licencias, _extras = _licencias_desde_formulario_factura(plan)
        monto = _monto_desde_formulario_factura(plan, licencias)
    except (TypeError, ValueError):
        flash('Monto o licencias inválidos.', 'error')
        return redirect(url_for('plataforma_factura_nueva'))
    inicio, fin = _periodo_mes_facturacion()
    crear_factura_plataforma(
        {
            'empresa_id': empresa_id,
            'fecha': request.form.get('fecha') or date.today().isoformat(),
            'periodo_inicio': request.form.get('periodo_inicio') or inicio.isoformat(),
            'periodo_fin': request.form.get('periodo_fin') or fin.isoformat(),
            'plan': plan,
            'licencias': licencias,
            'monto': monto,
            'notas': sanitize_input(request.form.get('notas', ''), 500),
        },
        creado_por=current_user.id,
    )
    flash('Factura de cliente creada.', 'success')
    return redirect(url_for('plataforma_facturas'))


@_solo_dueno
def plataforma_factura_editar(factura_id):
    factura = obtener_factura_plataforma(factura_id)
    if not factura:
        flash('Factura no encontrada.', 'error')
        return redirect(url_for('plataforma_facturas'))
    if factura.get('estado') != 'pendiente':
        flash('Solo puede editar facturas pendientes de cobro.', 'warning')
        return redirect(url_for('plataforma_facturas'))
    precios = catalogo_precios()
    if request.method == 'GET':
        plan = factura.get('plan') or 'basico'
        licencias = int(factura.get('licencias') or PLAN_LICENCIAS.get(plan, 1))
        extras = licencias_adicionales_cobrables(plan, licencias)
        return render_template(
            'admin/plataforma/factura_form.html',
            empresas=[],
            empresa_id=factura['empresa_id'],
            factura=factura,
            valores={
                'fecha': str(factura.get('fecha') or '')[:10],
                'periodo_inicio': str(factura.get('periodo_inicio') or '')[:10],
                'periodo_fin': str(factura.get('periodo_fin') or '')[:10],
                'plan': plan,
                'licencias': licencias,
                'licencias_adicionales': extras,
                'monto': format(float(factura.get('monto') or 0), 'f'),
                'notas': factura.get('notas') or '',
            },
            precios=precios,
            plan_licencias=PLAN_LICENCIAS,
            plan_nombres=PLAN_NOMBRES,
            max_licencias_adicionales=max(MAX_LICENCIAS_ADICIONALES, extras),
        )
    plan = request.form.get('plan', 'basico').strip()
    if plan not in PLAN_USD:
        flash('Plan inválido.', 'error')
        return redirect(url_for('plataforma_factura_editar', factura_id=factura_id))
    try:
        licencias, _extras = _licencias_desde_formulario_factura(plan)
        monto = _monto_desde_formulario_factura(plan, licencias)
    except (TypeError, ValueError):
        flash('Monto o licencias inválidos.', 'error')
        return redirect(url_for('plataforma_factura_editar', factura_id=factura_id))
    ok, mensaje = actualizar_factura_plataforma(
        factura_id,
        {
            'fecha': request.form.get('fecha') or date.today().isoformat(),
            'periodo_inicio': request.form.get('periodo_inicio') or date.today().isoformat(),
            'periodo_fin': request.form.get('periodo_fin') or date.today().isoformat(),
            'plan': plan,
            'licencias': licencias,
            'monto': monto,
            'notas': sanitize_input(request.form.get('notas', ''), 500),
        },
    )
    flash(mensaje, 'success' if ok else 'error')
    return redirect(url_for('plataforma_facturas') if ok else url_for(
        'plataforma_factura_editar', factura_id=factura_id,
    ))


@_solo_dueno
def plataforma_factura_estado(factura_id, estado):
    if cambiar_estado_factura_plataforma(factura_id, estado):
        flash(f'Factura marcada como {estado}.', 'success')
    else:
        flash('No se pudo actualizar la factura.', 'error')
    return redirect(url_for('plataforma_facturas'))


def _respuesta_pdf_factura_plataforma(factura_id, *, descargar):
    factura = obtener_factura_plataforma(factura_id)
    if not factura:
        flash('Factura no encontrada.', 'error')
        return redirect(url_for('plataforma_facturas'))
    try:
        pdf = generar_pdf_factura_plataforma(factura)
    except Exception:
        flash('No se pudo generar el PDF de la factura.', 'error')
        return redirect(url_for('plataforma_facturas'))
    nombre = f"{factura.get('numero') or factura_id}.pdf"
    return send_file(
        pdf,
        mimetype='application/pdf',
        as_attachment=descargar,
        download_name=nombre,
    )


@_solo_dueno
def plataforma_factura_ver(factura_id):
    """Abrir el PDF en el navegador."""
    return _respuesta_pdf_factura_plataforma(factura_id, descargar=False)


@_solo_dueno
def plataforma_factura_pdf(factura_id):
    return _respuesta_pdf_factura_plataforma(factura_id, descargar=True)


@_solo_dueno
def plataforma_factura_enviar(factura_id):
    factura = obtener_factura_plataforma(factura_id)
    if not factura:
        flash('Factura no encontrada.', 'error')
        return redirect(url_for('plataforma_facturas'))
    correo = sanitize_input(
        request.form.get('correo', factura.get('empresa_email') or ''),
        100,
    ).strip().lower()
    ok, detalle = enviar_factura_plataforma_por_correo(factura, correo)
    if ok:
        flash(f'Factura enviada a {detalle}.', 'success')
    else:
        flash(detalle, 'error')
    return redirect(url_for('plataforma_facturas'))


@_solo_dueno
def plataforma_reportes():
    hoy = date.today()
    filtros = {
        'desde': request.args.get('desde', (hoy - timedelta(days=30)).isoformat()),
        'hasta': request.args.get('hasta', hoy.isoformat()),
        'estado': request.args.get('estado', '').strip(),
    }
    facturas, resumen = resumen_facturacion_plataforma({
        key: value for key, value in filtros.items() if value
    })
    deudoras = empresas_pendientes_pago()
    resumen['empresas_deudoras'] = len(deudoras)
    resumen['monto_deudoras'] = sum(
        float(item.get('monto_pendiente') or 0) for item in deudoras
    )
    visitas = resumen_visitas_pagina(30)
    return render_template(
        'admin/plataforma/reportes.html',
        facturas=facturas,
        resumen=resumen,
        filtros=filtros,
        deudoras=deudoras,
        visitas=visitas,
    )


def register_platform_routes(app):
    app.add_url_rule(
        '/solicitar-demo', 'solicitar_demo', solicitar_demo,
        methods=['GET', 'POST'],
    )
    app.add_url_rule(
        '/admin/plataforma/dashboard',
        'plataforma_dashboard',
        plataforma_dashboard,
    )
    app.add_url_rule(
        '/admin/plataforma/alertas', 'plataforma_alertas', plataforma_alertas,
    )
    app.add_url_rule(
        '/admin/plataforma/demos', 'plataforma_demos', plataforma_demos,
    )
    app.add_url_rule(
        '/admin/plataforma/upgrades', 'plataforma_upgrades', plataforma_upgrades,
    )
    app.add_url_rule(
        '/admin/plataforma/demos/<int:solicitud_id>/activar',
        'plataforma_demo_activar', plataforma_demo_activar,
        methods=['POST'],
    )
    app.add_url_rule(
        '/admin/plataforma/demos/<int:solicitud_id>/descartar',
        'plataforma_demo_descartar', plataforma_demo_descartar,
        methods=['POST'],
    )
    app.add_url_rule(
        '/admin/empresas/<int:empresa_id>/demo-7',
        'plataforma_empresa_demo', plataforma_empresa_demo,
        methods=['POST'],
    )
    app.add_url_rule(
        '/admin/empresas/<int:empresa_id>/alta',
        'plataforma_empresa_alta', plataforma_empresa_alta,
        methods=['GET', 'POST'],
    )
    app.add_url_rule(
        '/admin/plataforma/facturas', 'plataforma_facturas', plataforma_facturas,
    )
    app.add_url_rule(
        '/admin/plataforma/facturas/nueva', 'plataforma_factura_nueva',
        plataforma_factura_nueva, methods=['GET', 'POST'],
    )
    app.add_url_rule(
        '/admin/plataforma/facturas/<int:factura_id>/editar',
        'plataforma_factura_editar',
        plataforma_factura_editar,
        methods=['GET', 'POST'],
    )
    app.add_url_rule(
        '/admin/plataforma/facturas/<int:factura_id>/ver',
        'plataforma_factura_ver', plataforma_factura_ver,
    )
    app.add_url_rule(
        '/admin/plataforma/facturas/<int:factura_id>/pdf',
        'plataforma_factura_pdf', plataforma_factura_pdf,
    )
    app.add_url_rule(
        '/admin/plataforma/facturas/<int:factura_id>/enviar',
        'plataforma_factura_enviar', plataforma_factura_enviar,
        methods=['POST'],
    )
    app.add_url_rule(
        '/admin/plataforma/facturas/<int:factura_id>/<any(pagada, anulada, pendiente):estado>',
        'plataforma_factura_estado', plataforma_factura_estado,
        methods=['POST'],
    )
    app.add_url_rule(
        '/admin/plataforma/reportes', 'plataforma_reportes', plataforma_reportes,
    )
