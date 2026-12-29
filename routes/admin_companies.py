"""Administración de empresas y diagnóstico multiempresa."""

import logging
import re
from datetime import date, datetime

from flask import flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from core.config import REQUIRED_TENANT_TABLES
from core.database import execute_query, execute_update
from core.presentation import SOPORTE_EMAIL_PREDETERMINADO
from auth.helpers import usuario_es_dueno_software
from core.security import rate_limit
from core.tenant import get_current_tenant_id
from routes.support import (
    sanitize_input,
    validar_nombre_empresa,
    error_cedula,
    error_rnc,
    validate_digits,
    validate_email,
    validate_int,
)
from services.catalogos_ars import sembrar_ars_tenant
from services.plan_features import planes_permitidos_para_tipo
from services.datos_guia import sembrar_datos_guia_tenant
from services.plan_upgrades import (
    PLAN_ETIQUETAS,
    PLAN_ORDEN,
    UPGRADE_GRACIA_DIAS,
    contratar_desde_demo,
    planes_superiores,
    solicitar_upgrade_plan,
    tenant_debe_contratar_despues_demo,
    upgrade_pendiente_empresa,
)
from services.platform import PLAN_LICENCIAS

MAX_LICENCIAS_ADICIONALES = 20
from services.tipo_cambio import catalogo_precios
from services.subscriptions import (
    dias_habiles_gracia_restantes,
    fecha_limite_acceso_plan,
    inactivar_demos_vencidos,
    plan_debe_bloquearse,
    plan_en_gracia,
    verificar_suscripciones_vencidas,
)
from services.tenant_cleanup import (
    eliminar_empresa_demo_vacia,
    motivo_no_eliminar_demo,
)

logger = logging.getLogger(__name__)

_EMPRESAS_ORDEN = {
    'razon': 'COALESCE(e.razon_social, e.nombre)',
    'licencias': (
        'CASE WHEN e.licencias_totales > 0 '
        'THEN e.licencias_usadas / e.licencias_totales ELSE 0 END'
    ),
    'usuarios': 'total_usuarios',
    'login': 'ultimo_login',
    'meta': 'e.fecha_fin',
}


def _orden_lista_empresas():
    sort = sanitize_input(request.args.get('sort', ''), 20)
    desc = request.args.get('dir', '').strip().lower() == 'desc'
    sql_dir = 'DESC' if desc else 'ASC'
    if sort == 'login':
        nulls = 'ultimo_login IS NULL, '
        return f'{nulls}ultimo_login {sql_dir}'
    if sort == 'meta':
        return (
            f'e.fecha_fin IS NULL, e.fecha_fin {sql_dir}, '
            f'e.plan {sql_dir}, e.estado {sql_dir}'
        )
    if sort in _EMPRESAS_ORDEN:
        return f'{_EMPRESAS_ORDEN[sort]} {sql_dir}'
    return 'e.fecha_creacion DESC'


def _es_super_administrador():
    return usuario_es_dueno_software(current_user)


@login_required
def admin_empresas():
    if current_user.perfil != 'Administrador':
        flash('No tienes permisos para gestionar empresas', 'error')
        return redirect(url_for('facturacion_menu'))
    tenant_id = get_current_tenant_id()
    order_by = _orden_lista_empresas()
    sort_col = sanitize_input(request.args.get('sort', ''), 20)
    sort_dir = (
        'desc' if request.args.get('dir', '').strip().lower() == 'desc' else 'asc'
    )
    if tenant_id is None:
        empresas = execute_query(
            f"""
            SELECT e.*, COUNT(u.id) AS total_usuarios,
                   MAX(u.last_login) AS ultimo_login,
                   COALESCE(
                       NULLIF(TRIM(e.email), ''),
                       (
                           SELECT u2.email FROM usuarios u2
                           WHERE u2.tenant_id=e.id AND u2.activo=1
                           ORDER BY (u2.perfil='Administrador') DESC, u2.id ASC
                           LIMIT 1
                       )
                   ) AS correo_contacto
            FROM empresas e
            LEFT JOIN usuarios u ON e.id=u.tenant_id AND u.activo=1
            GROUP BY e.id ORDER BY {order_by}
            """,
            fetch='all',
        )
    else:
        empresas = execute_query(
            f"""
            SELECT e.*, COUNT(u.id) AS total_usuarios,
                   MAX(u.last_login) AS ultimo_login,
                   COALESCE(
                       NULLIF(TRIM(e.email), ''),
                       (
                           SELECT u2.email FROM usuarios u2
                           WHERE u2.tenant_id=e.id AND u2.activo=1
                           ORDER BY (u2.perfil='Administrador') DESC, u2.id ASC
                           LIMIT 1
                       )
                   ) AS correo_contacto
            FROM empresas e
            LEFT JOIN usuarios u ON e.id=u.tenant_id AND u.activo=1
            WHERE e.id = %s GROUP BY e.id ORDER BY {order_by}
            """,
            (tenant_id,),
            fetch='all',
        ) or []
    demos_apagados = inactivar_demos_vencidos()
    suspendidas = verificar_suscripciones_vencidas()
    if demos_apagados > 0:
        flash(
            f'{demos_apagados} demo(s) inactivado(s) al cumplir los 7 días',
            'warning',
        )
    if suspendidas > 0:
        flash(
            f'{suspendidas} empresa(s) suspendida(s) por vencimiento '
            'de suscripción',
            'warning',
        )
    for empresa in empresas:
        _decorate_subscription(empresa)
        if _es_super_administrador() and empresa.get('es_demo'):
            empresa['puede_eliminar_demo'] = (
                motivo_no_eliminar_demo(empresa['id']) is None
            )
        else:
            empresa['puede_eliminar_demo'] = False
    return render_template(
        'admin/empresas/lista.html',
        empresas=empresas,
        es_dueno_software=_es_super_administrador(),
        sort_col=sort_col,
        sort_dir=sort_dir,
    )


def _decorate_subscription(empresa):
    fecha_fin = empresa.get('fecha_fin')
    if not fecha_fin:
        empresa.update(
            dias_restantes=None,
            estado_suscripcion='sin_fecha',
            estado_texto='Sin fecha',
            estado_clase='secondary',
            estado_icono='calendar',
        )
        return
    try:
        if isinstance(fecha_fin, str):
            fecha_fin = datetime.strptime(fecha_fin, '%Y-%m-%d').date()
        dias = (fecha_fin - date.today()).days
        empresa['dias_restantes'] = dias
        if empresa.get('es_demo') and dias < 0:
            values = ('demo_vencido', 'DEMO VENCIDO', 'danger', 'ban')
        elif empresa.get('es_demo'):
            values = ('demo', f'DEMO {dias}d', 'info', 'flask')
        elif plan_en_gracia(fecha_fin):
            restantes = dias_habiles_gracia_restantes(fecha_fin)
            values = (
                'gracia',
                f'GRACIA {restantes}d hábiles',
                'warning',
                'hourglass-half',
            )
        elif dias < 0:
            values = ('vencida', 'VENCIDA', 'danger', 'exclamation-circle')
        elif dias <= 7:
            values = ('urgente', f'{dias}d - URGENTE', 'danger', 'exclamation-triangle')
        elif dias <= 30:
            values = ('proximo', f'{dias} días', 'warning', 'clock')
        else:
            values = ('vigente', f'{dias} días', 'success', 'check-circle')
        (
            empresa['estado_suscripcion'],
            empresa['estado_texto'],
            empresa['estado_clase'],
            empresa['estado_icono'],
        ) = values
    except (TypeError, ValueError):
        empresa.update(
            dias_restantes=None,
            estado_suscripcion='error',
            estado_texto='Error',
            estado_clase='secondary',
            estado_icono='question',
        )


def _fecha_iso(value):
    if value is None:
        return ''
    if hasattr(value, 'strftime'):
        return value.strftime('%Y-%m-%d')
    return str(value)[:10]


def _gracia_plan_empresa(empresa):
    if not empresa or empresa.get('es_demo') or not empresa.get('fecha_fin'):
        return None
    fecha_fin = empresa.get('fecha_fin')
    limite = fecha_limite_acceso_plan(fecha_fin)
    if not limite:
        return None
    return {
        'en_gracia': plan_en_gracia(fecha_fin),
        'bloqueado': plan_debe_bloquearse(fecha_fin),
        'dias_habiles': dias_habiles_gracia_restantes(fecha_fin),
        'fecha_limite': limite.strftime('%d/%m/%Y'),
    }


def _texto_formulario(value):
    """Evita pintar NULL de MySQL como el texto 'None' en el formulario."""
    if value is None:
        return ''
    texto = str(value).strip()
    if texto.lower() == 'none':
        return ''
    return texto


def _empresa_para_formulario(empresa):
    data = dict(empresa)
    for campo in (
        'nombre', 'razon_social', 'rnc', 'telefono', 'email', 'direccion',
    ):
        data[campo] = _texto_formulario(data.get(campo))
    data['fecha_inicio'] = _fecha_iso(data.get('fecha_inicio'))
    data['fecha_fin'] = _fecha_iso(data.get('fecha_fin'))
    return data


def _licencias_adicionales_de_empresa(empresa):
    if not empresa:
        return 0
    plan = empresa.get('plan') or 'basico'
    incluidas = PLAN_LICENCIAS.get(plan, 1)
    totales = int(empresa.get('licencias_totales') or incluidas)
    return max(0, totales - incluidas)


def _licencias_totales_desde_formulario(plan):
    """Licencias del plan más las adicionales cobradas aparte."""
    incluidas = PLAN_LICENCIAS.get(plan, 1)
    if 'licencias_adicionales' in request.form:
        extras = validate_int(
            (request.form.get('licencias_adicionales') or '0').strip(),
            min_value=0,
            max_value=1000,
            default=0,
        )
        if extras is None:
            extras = 0
        if plan == 'basico':
            extras = 0
        elif extras > MAX_LICENCIAS_ADICIONALES:
            extras = MAX_LICENCIAS_ADICIONALES
        return incluidas + extras
    total = validate_int(
        (request.form.get('licencias_totales') or '').strip(),
        min_value=1,
        max_value=1000,
        default=None,
    )
    return total if total is not None else incluidas


def _company_form_values():
    return {
        'nombre': sanitize_input(request.form.get('nombre', ''), 255),
        'razon_social': sanitize_input(request.form.get('razon_social', ''), 255),
        'rnc': _texto_formulario(sanitize_input(request.form.get('rnc', ''), 20)),
        'telefono': sanitize_input(request.form.get('telefono', ''), 20),
        'email': request.form.get('email', '').strip().lower(),
        'direccion': _texto_formulario(
            sanitize_input(request.form.get('direccion', ''), 500)
        ),
        'fecha_inicio': request.form.get('fecha_inicio'),
        'fecha_fin': request.form.get('fecha_fin'),
        'licencias_totales': _licencias_totales_desde_formulario(
            request.form.get('plan', '').strip()
        ),
        'plan': request.form.get('plan', '').strip(),
        'tipo_empresa': request.form.get('tipo_empresa', '').strip(),
        'estado': request.form.get('estado', '').strip(),
    }


def _validate_company(values, editing=False, empresa=None):
    if values['tipo_empresa'] not in ('medico', 'centro_salud'):
        return 'Tipo de empresa inválido'
    rnc_previo = _texto_formulario((empresa or {}).get('rnc'))
    direccion_previa = _texto_formulario((empresa or {}).get('direccion'))
    required = [
        'nombre', 'razon_social', 'telefono', 'email',
        'fecha_inicio', 'fecha_fin', 'licencias_totales', 'plan',
    ]
    # En altas el RNC y la dirección siguen siendo obligatorios. Si una
    # empresa ya existía sin esos datos, el dueño puede renovar fechas.
    if not editing or rnc_previo:
        required.append('rnc')
    if not editing or direccion_previa:
        required.append('direccion')
    if editing:
        required.append('estado')
    if any(values[key] in (None, '') for key in required):
        return 'Todos los campos son obligatorios'
    error_nombre = validar_nombre_empresa(values.get('nombre'))
    if error_nombre:
        return error_nombre
    rnc_digits = re.sub(r'\D', '', values['rnc'] or '')
    values['rnc'] = rnc_digits or None
    telefono_digits = re.sub(r'\D', '', values['telefono'] or '')
    values['telefono'] = telefono_digits
    if rnc_digits:
        if values['tipo_empresa'] == 'medico':
            # Médico/consultorio: cédula (11) o RNC personal (9), ambos válidos ante DGII.
            if len(rnc_digits) == 11:
                if error_cedula(rnc_digits):
                    return error_cedula(rnc_digits)
            elif len(rnc_digits) == 9:
                if error_rnc(rnc_digits):
                    return error_rnc(rnc_digits)
            else:
                return 'La cédula debe tener 11 números (o RNC de 9 números)'
        elif not validate_digits(rnc_digits, 9):
            return 'El RNC debe tener 9 números, sin guiones.'
        elif error_rnc(rnc_digits):
            return error_rnc(rnc_digits)
    elif not editing or rnc_previo:
        if values['tipo_empresa'] == 'medico':
            return 'La cédula debe tener 11 números (o RNC de 9 números)'
        return 'El RNC debe tener 9 números, sin guiones.'
    if not values.get('direccion') and (not editing or direccion_previa):
        return 'Todos los campos son obligatorios'
    if not validate_digits(telefono_digits, 10):
        return 'El teléfono debe contener exactamente 10 números'
    if not validate_email(values['email']):
        return 'Debe introducir un email válido'
    from services.identificadores import error_rnc_en_otra_empresa
    duplicado = error_rnc_en_otra_empresa(
        rnc_digits,
        values.get('empresa_id'),
    )
    if duplicado:
        return duplicado
    if values['plan'] not in ('basico', 'profesional', 'empresarial'):
        return 'Debe seleccionar un plan válido'
    # Tipo y plan solo los cambia el dueño; para el admin de la empresa vienen
    # de la base y no deben bloquearle editar teléfono, dirección, etc.
    if usuario_es_dueno_software(current_user):
        from services.plan_features import error_plan_para_tipo
        error_plan = error_plan_para_tipo(values['tipo_empresa'], values['plan'])
        if error_plan:
            return error_plan
    if editing and values['estado'] not in ('activo', 'suspendido', 'inactivo'):
        return 'Debe seleccionar un estado válido'
    try:
        start = datetime.strptime(values['fecha_inicio'], '%Y-%m-%d').date()
        end = datetime.strptime(values['fecha_fin'], '%Y-%m-%d').date()
        if end <= start:
            return 'La fecha de fin debe ser posterior a la fecha de inicio'
        fecha_fin_previa = (empresa or {}).get('fecha_fin')
        if isinstance(fecha_fin_previa, str) and fecha_fin_previa:
            try:
                fecha_fin_previa = datetime.strptime(
                    fecha_fin_previa[:10], '%Y-%m-%d'
                ).date()
            except ValueError:
                fecha_fin_previa = None
        if (
            editing
            and usuario_es_dueno_software(current_user)
            and plan_debe_bloquearse(end)
            and values['estado'] == 'activo'
        ):
            values['estado'] = 'suspendido'
            flash(
                'La fecha de fin y los 7 días hábiles de gracia ya pasaron. '
                'El estado se cambió a "suspendido" automáticamente.',
                'warning',
            )
        elif (
            editing
            and usuario_es_dueno_software(current_user)
            and not plan_debe_bloquearse(end)
            and values['estado'] == 'suspendido'
            and fecha_fin_previa
            and fecha_fin_previa < date.today()
        ):
            values['estado'] = 'activo'
            flash(
                'La suscripción se renovó y el estado se cambió a '
                '"activo" automáticamente.',
                'success',
            )
        elif (
            editing
            and usuario_es_dueno_software(current_user)
            and not plan_debe_bloquearse(end)
            and values['estado'] == 'suspendido'
        ):
            flash(
                'La fecha de fin ya está vigente. Cambie el estado a '
                '"Activo" para reactivar el acceso de la empresa.',
                'warning',
            )
    except ValueError:
        return 'Fechas inválidas'
    if not values.get('direccion'):
        values['direccion'] = None
    return None


def _conservar_suscripcion_si_no_es_dueno(values, empresa):
    """Fechas, plan, licencias, estado y tipo solo los cambia el dueño del software."""
    if usuario_es_dueno_software(current_user) or not empresa:
        return values
    values['fecha_inicio'] = _fecha_iso(empresa.get('fecha_inicio'))
    values['fecha_fin'] = _fecha_iso(empresa.get('fecha_fin'))
    values['licencias_totales'] = empresa.get('licencias_totales')
    values['plan'] = empresa.get('plan') or values.get('plan')
    values['estado'] = empresa.get('estado') or values.get('estado')
    values['tipo_empresa'] = empresa.get('tipo_empresa') or values.get('tipo_empresa')
    return values


@login_required
def admin_empresas_nueva():
    if get_current_tenant_id() is not None:
        flash(
            'No tienes permisos para crear empresas. Solo Super '
            'Administradores pueden crear nuevas empresas.',
            'error',
        )
        return redirect(url_for('admin_empresas'))
    if current_user.perfil != 'Administrador':
        flash('No tienes permisos', 'error')
        return redirect(url_for('facturacion_menu'))
    if request.method == 'GET':
        return render_template(
            'admin/empresas/form.html',
            empresa=None,
            plan_licencias=PLAN_LICENCIAS,
            licencias_adicionales=0,
            max_licencias_adicionales=MAX_LICENCIAS_ADICIONALES,
            precios=catalogo_precios(),
        )
    values = _company_form_values()
    error = _validate_company(values)
    if error:
        flash(error, 'error')
        return redirect(url_for('admin_empresas_nueva'))
    if execute_query('SELECT id FROM empresas WHERE nombre=%s', (values['nombre'],)):
        flash('Ya existe una empresa con ese nombre', 'error')
        return redirect(url_for('admin_empresas_nueva'))
    empresa_id = execute_update(
        """
        INSERT INTO empresas (
            nombre, razon_social, rnc, telefono, email, direccion,
            fecha_inicio, fecha_fin, licencias_totales, licencias_usadas,
            plan, estado, tipo_empresa, creado_por
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,0,%s,'activo',%s,%s)
        """,
        (
            values['nombre'], values['razon_social'], values['rnc'],
            values['telefono'], values['email'], values['direccion'],
            values['fecha_inicio'], values['fecha_fin'],
            values['licencias_totales'], values['plan'],
            values['tipo_empresa'], current_user.id,
        ),
    )
    sembrar_ars_tenant(empresa_id)
    from services.catalogo_medicamentos import sembrar_medicamentos_tenant
    sembrar_medicamentos_tenant(empresa_id)
    sembrar_datos_guia_tenant(
        empresa_id,
        values['tipo_empresa'],
        values['telefono'],
        values['email'],
    )
    from services.tenant_roles import sembrar_roles_sistema
    sembrar_roles_sistema(empresa_id)
    flash(f'Empresa "{values["nombre"]}" creada exitosamente', 'success')
    return redirect(url_for('admin_empresas'))


@login_required
def admin_empresas_editar(empresa_id):
    if current_user.perfil != 'Administrador':
        flash('No tienes permisos', 'error')
        return redirect(url_for('facturacion_menu'))
    tenant_id = get_current_tenant_id()
    empresa = execute_query('SELECT * FROM empresas WHERE id=%s', (empresa_id,))
    if not empresa:
        flash('Empresa no encontrada', 'error')
        return redirect(url_for('admin_empresas'))
    if tenant_id is not None and empresa['id'] != tenant_id:
        flash(
            'No tienes permisos para editar esta empresa. Solo puedes editar '
            'tu propia empresa.',
            'error',
        )
        return redirect(url_for('admin_empresas'))
    from services.company_email_change import asegurar_columnas_cambio_correo

    asegurar_columnas_cambio_correo()
    if request.method == 'GET':
        empresa = execute_query(
            'SELECT * FROM empresas WHERE id=%s', (empresa_id,),
        ) or empresa
        empresa = _empresa_para_formulario(empresa)
        precios = catalogo_precios()
        return render_template(
            'admin/empresas/form.html',
            empresa=empresa,
            plan_licencias=PLAN_LICENCIAS,
            licencias_adicionales=_licencias_adicionales_de_empresa(empresa),
            max_licencias_adicionales=MAX_LICENCIAS_ADICIONALES,
            precios=catalogo_precios(),
            administradores=_administradores_de_empresa(empresa_id),
            upgrade_pendiente=upgrade_pendiente_empresa(empresa_id),
            planes_upgrade=planes_permitidos_para_tipo(
                empresa.get('tipo_empresa'), planes_superiores(empresa.get('plan')),
            ),
            plan_etiquetas=PLAN_ETIQUETAS,
            precios_planes=precios,
            upgrade_gracia_dias=UPGRADE_GRACIA_DIAS,
            gracia_plan=_gracia_plan_empresa(empresa),
        )
    values = _company_form_values()
    values = _conservar_suscripcion_si_no_es_dueno(values, empresa)
    values['empresa_id'] = empresa_id
    error = _validate_company(values, editing=True, empresa=empresa)
    if error:
        flash(error, 'error')
        return redirect(url_for('admin_empresas_editar', empresa_id=empresa_id))
    email_vigente = (empresa.get('email') or '').strip().lower()
    execute_update(
        """
        UPDATE empresas SET nombre=%s, razon_social=%s, rnc=%s,
            telefono=%s, email=%s, direccion=%s, fecha_inicio=%s,
            fecha_fin=%s, licencias_totales=%s, plan=%s, estado=%s,
            tipo_empresa=%s WHERE id=%s
        """,
        (
            values['nombre'], values['razon_social'], values['rnc'],
            values['telefono'], email_vigente, values['direccion'],
            values['fecha_inicio'], values['fecha_fin'],
            values['licencias_totales'], values['plan'], values['estado'],
            values['tipo_empresa'], empresa_id,
        ),
    )
    from services.catalogo_medicamentos import sembrar_medicamentos_tenant
    sembrar_medicamentos_tenant(empresa_id)
    from services.company_email_change import solicitar_cambio_correo_empresa

    estado, detalle = solicitar_cambio_correo_empresa(
        empresa_id, email_vigente, values['email'], values['nombre'],
    )
    if estado == 'enviado':
        flash(
            f'Empresa "{values["nombre"]}" actualizada. El correo sigue siendo '
            f'{email_vigente} hasta que abran el enlace enviado a {detalle}.',
            'success',
        )
    elif estado == 'fallo':
        flash(
            f'Los demás datos se guardaron, pero el correo no cambió: {detalle}',
            'error',
        )
    else:
        flash(f'Empresa "{values["nombre"]}" actualizada exitosamente', 'success')
    return redirect(url_for('admin_empresas'))


@login_required
def contratar_plan():
    """Tras demo vencida: el administrador elige plan y reactiva el consultorio."""
    from auth.helpers import destino_inicio_sesion, usuario_es_administrador
    from auth.helpers import usuario_es_dueno_software

    tenant_id = get_current_tenant_id()
    if usuario_es_dueno_software(current_user) or not tenant_id:
        return redirect(url_for('admin_empresas'))
    if not tenant_debe_contratar_despues_demo(tenant_id):
        return redirect(url_for(destino_inicio_sesion(current_user)))
    empresa = execute_query('SELECT * FROM empresas WHERE id=%s', (tenant_id,)) or {}
    puede_contratar = usuario_es_administrador(current_user)
    if request.method == 'POST':
        if not puede_contratar:
            flash(
                'Solo el administrador del consultorio puede contratar un plan.',
                'error',
            )
            return redirect(url_for('contratar_plan'))
        plan = (request.form.get('plan') or '').strip()
        ok, mensaje, _ = contratar_desde_demo(
            tenant_id, plan, getattr(current_user, 'id', None),
        )
        flash(mensaje, 'success' if ok else 'error')
        if ok:
            return redirect(url_for(destino_inicio_sesion(current_user)))
        return redirect(url_for('contratar_plan'))
    return render_template(
        'contratar_plan.html',
        empresa=empresa,
        planes=planes_permitidos_para_tipo(
            empresa.get('tipo_empresa'), list(PLAN_ORDEN),
        ),
        plan_etiquetas=PLAN_ETIQUETAS,
        precios_planes=catalogo_precios(),
        upgrade_gracia_dias=UPGRADE_GRACIA_DIAS,
        puede_contratar=puede_contratar,
        soporte_email=SOPORTE_EMAIL_PREDETERMINADO,
    )


@login_required
def admin_empresa_solicitar_upgrade(empresa_id):
    if current_user.perfil != 'Administrador':
        flash('No tienes permisos', 'error')
        return redirect(url_for('facturacion_menu'))
    tenant_id = get_current_tenant_id()
    if tenant_id is not None and tenant_id != empresa_id:
        flash('Solo puede mejorar el plan de su propia empresa.', 'error')
        return redirect(url_for('admin_empresas'))
    if usuario_es_dueno_software(current_user):
        flash('Como dueño del software, edite el plan directamente en este formulario.', 'info')
        return redirect(url_for('admin_empresas_editar', empresa_id=empresa_id))
    plan_nuevo = (request.form.get('plan_nuevo') or '').strip()
    ok, mensaje, _ = solicitar_upgrade_plan(
        empresa_id, plan_nuevo, getattr(current_user, 'id', None),
    )
    flash(mensaje, 'success' if ok else 'error')
    return redirect(url_for('admin_empresas_editar', empresa_id=empresa_id))


@rate_limit(max_requests=10, window=300)
def confirmar_correo_empresa(token):
    from services.company_email_change import confirmar_cambio_correo_empresa

    ok, mensaje = confirmar_cambio_correo_empresa(token)
    flash(mensaje, 'success' if ok else 'error')
    if current_user.is_authenticated:
        return redirect(url_for('admin_empresas'))
    return redirect(url_for('login'))


@login_required
def admin_empresas_eliminar_demo(empresa_id):
    if not _es_super_administrador():
        flash('No tienes permisos', 'error')
        return redirect(url_for('admin_empresas'))
    ok, mensaje = eliminar_empresa_demo_vacia(empresa_id)
    flash(mensaje, 'success' if ok else 'error')
    return redirect(url_for('admin_empresas'))


@login_required
def verificar_multitenant():
    if not _es_super_administrador():
        return jsonify({'error': 'No tienes permisos'}), 403
    result = {
        'titulo': 'VERIFICACIÓN SISTEMA MULTI-TENANT',
        'fecha': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'estado_general': 'OK',
        'errores': [],
        'advertencias': [],
        'detalles': {},
    }
    try:
        empresas = execute_query('SELECT COUNT(*) AS total FROM empresas')
        result['detalles']['tabla_empresas'] = {
            'existe': True,
            'total_empresas': empresas['total'],
        }
        default = execute_query('SELECT * FROM empresas WHERE id=1')
        if default:
            result['detalles']['empresa_default'] = {
                'existe': True,
                'nombre': default['nombre'],
                'licencias_totales': default['licencias_totales'],
                'licencias_usadas': default['licencias_usadas'],
                'licencias_disponibles': (
                    default['licencias_totales'] - default['licencias_usadas']
                ),
                'plan': default['plan'],
                'estado': default['estado'],
            }
        else:
            result['advertencias'].append(
                'No existe empresa con ID=1 (empresa por defecto)',
            )
        ok, missing = [], []
        for table in REQUIRED_TENANT_TABLES:
            try:
                if execute_query(f"SHOW COLUMNS FROM {table} LIKE 'tenant_id'"):
                    ok.append(table)
                else:
                    missing.append(table)
                    result['errores'].append(
                        f'Tabla {table} NO tiene columna tenant_id',
                    )
            except Exception as error:
                missing.append(table)
                result['errores'].append(
                    f'Error verificando tabla {table}: {error}',
                )
        result['detalles']['columnas_tenant_id'] = {
            'total_tablas': len(REQUIRED_TENANT_TABLES),
            'tablas_ok': len(ok),
            'tablas_faltantes': len(missing),
            'lista_ok': ok,
            'lista_faltantes': missing,
        }
        # El dueño y el equipo ClinicRD usan tenant_id nulo a propósito.
        without_tenant = execute_query(
            '''
            SELECT COUNT(*) AS total
            FROM usuarios u
            LEFT JOIN empresas e ON e.id=u.tenant_id
            WHERE u.tenant_id=0
               OR (u.tenant_id IS NOT NULL AND e.id IS NULL)
            ''',
        )
        if without_tenant and without_tenant['total'] > 0:
            result['advertencias'].append(
                f'{without_tenant["total"]} usuarios con tenant_id inválido',
            )
        users = execute_query(
            'SELECT tenant_id, COUNT(*) AS total FROM usuarios '
            'WHERE activo=1 GROUP BY tenant_id',
            fetch='all',
        ) or []
        result['detalles']['usuarios_por_tenant'] = [
            {'tenant_id': user['tenant_id'], 'total': user['total']}
            for user in users
        ]
        triggers = execute_query(
            "SHOW TRIGGERS WHERE `Trigger` LIKE 'trg_usuarios_%%'",
            fetch='all',
        ) or []
        result['detalles']['triggers'] = {
            'total': len(triggers),
            'esperados': 0,
            'ok': True,
            'lista': [trigger['Trigger'] for trigger in triggers],
        }
        indexes = execute_query(
            """
            SELECT TABLE_NAME, INDEX_NAME FROM information_schema.STATISTICS
            WHERE TABLE_SCHEMA=DATABASE() AND INDEX_NAME LIKE '%%tenant%%'
            """,
            fetch='all',
        ) or []
        result['detalles']['indices'] = {
            'total': len(indexes),
            'lista': [
                {'tabla': index['TABLE_NAME'], 'indice': index['INDEX_NAME']}
                for index in indexes
            ],
        }
        result['detalles']['usuario_actual'] = {
            'nombre': current_user.nombre,
            'email': current_user.email,
            'tenant_id': getattr(current_user, 'tenant_id', 'NO DISPONIBLE'),
            'empresa_nombre': getattr(
                current_user, 'empresa_nombre', 'NO DISPONIBLE',
            ),
        }
        if result['errores']:
            result['estado_general'] = 'ERROR'
        elif result['advertencias']:
            result['estado_general'] = 'ADVERTENCIAS'
        else:
            result['estado_general'] = 'PERFECTO ✅'
    except Exception as error:
        result['estado_general'] = 'ERROR CRÍTICO'
        result['errores'].append(f'Error durante verificación: {error}')
    return jsonify(result)


@login_required
def verificar_multitenant_visual():
    if not _es_super_administrador():
        flash('No tienes permisos', 'error')
        return redirect(url_for('admin_empresas'))
    return render_template('admin/empresas/verificar.html')


@login_required
def admin():
    from auth.helpers import destino_inicio_sesion
    return redirect(url_for(destino_inicio_sesion(current_user)))


def _administradores_de_empresa(empresa_id):
    return execute_query(
        '''
        SELECT u.id, u.nombre, u.email, u.activo
        FROM usuarios u
        WHERE u.tenant_id=%s
          AND (
            u.perfil='Administrador'
            OR EXISTS (
                SELECT 1
                FROM usuario_roles ur
                JOIN roles r
                  ON r.id=ur.rol_id AND r.tenant_id=ur.tenant_id
                WHERE ur.usuario_id=u.id
                  AND ur.tenant_id=u.tenant_id
                  AND r.nombre='Administrador'
                  AND r.activo=1
            )
          )
        ORDER BY u.nombre, u.id
        ''',
        (empresa_id,),
        fetch='all',
    ) or []


@login_required
def admin_empresa_clave_temporal(empresa_id, usuario_id):
    """El dueño envía una clave temporal al administrador que olvidó la suya."""
    if not _es_super_administrador():
        flash('Solo el dueño de ClinicRD puede reponer esa contraseña.', 'error')
        return redirect(url_for('admin_empresas'))
    usuario = execute_query(
        '''
        SELECT id, nombre, email, activo, tenant_id
        FROM usuarios
        WHERE id=%s AND tenant_id=%s
        ''',
        (usuario_id, empresa_id),
    )
    if not usuario or usuario['id'] not in {
        fila['id'] for fila in _administradores_de_empresa(empresa_id)
    }:
        flash('Ese usuario no es administrador de esta empresa.', 'error')
        return redirect(url_for('admin_empresas_editar', empresa_id=empresa_id))
    if not usuario.get('activo'):
        flash('Active el usuario antes de enviarle una contraseña.', 'error')
        return redirect(url_for('admin_empresas_editar', empresa_id=empresa_id))
    from services.password_change import (
        asignar_clave_temporal,
        generar_clave_temporal,
    )

    clave = generar_clave_temporal()
    ok, detalle = asignar_clave_temporal(
        usuario['id'],
        usuario['tenant_id'],
        usuario['email'],
        usuario.get('nombre'),
        clave,
    )
    if ok:
        flash(
            f'Enviamos una contraseña temporal a {usuario["email"]}. '
            'La anterior ya no sirve. Al entrar deberá crear una propia.',
            'success',
        )
    else:
        flash(
            f'No se envió la contraseña y la anterior sigue igual: {detalle}',
            'error',
        )
    return redirect(url_for('admin_empresas_editar', empresa_id=empresa_id))


def register_admin_company_routes(app):
    app.add_url_rule(
        '/contratar-plan',
        'contratar_plan',
        contratar_plan,
        methods=['GET', 'POST'],
    )
    app.add_url_rule('/admin/empresas', 'admin_empresas', admin_empresas)
    app.add_url_rule(
        '/admin/empresas/nueva', 'admin_empresas_nueva',
        admin_empresas_nueva, methods=['GET', 'POST'],
    )
    app.add_url_rule(
        '/admin/empresas/editar/<int:empresa_id>', 'admin_empresas_editar',
        admin_empresas_editar, methods=['GET', 'POST'],
    )
    app.add_url_rule(
        '/admin/empresas/<int:empresa_id>/upgrade-plan',
        'admin_empresa_solicitar_upgrade',
        admin_empresa_solicitar_upgrade,
        methods=['POST'],
    )
    app.add_url_rule(
        '/admin/empresas/<int:empresa_id>/clave-temporal/<int:usuario_id>',
        'admin_empresa_clave_temporal',
        admin_empresa_clave_temporal,
        methods=['POST'],
    )
    app.add_url_rule(
        '/confirmar-correo-empresa/<token>',
        'confirmar_correo_empresa',
        confirmar_correo_empresa,
    )
    app.add_url_rule(
        '/admin/empresas/eliminar-demo/<int:empresa_id>',
        'admin_empresas_eliminar_demo',
        admin_empresas_eliminar_demo,
        methods=['POST'],
    )
    app.add_url_rule(
        '/admin/verificar-multitenant', 'verificar_multitenant',
        verificar_multitenant,
    )
    app.add_url_rule(
        '/admin/verificar-multitenant-visual',
        'verificar_multitenant_visual',
        verificar_multitenant_visual,
    )
    app.add_url_rule('/admin', 'admin', admin)
