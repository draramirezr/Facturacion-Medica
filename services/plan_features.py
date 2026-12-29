"""Funciones disponibles según el plan de suscripción del tenant."""

from functools import wraps

from flask import flash, jsonify, redirect, request, url_for
from flask_login import current_user

PLAN_CENTRO_MEDICO = 'empresarial'
PLANES_CON_AGENDA = frozenset({'profesional', 'empresarial'})

MENSAJE_SOLO_CENTRO_MEDICO = (
    'Esta función está incluida en el plan Centro médico. '
    'Mejore su plan en la configuración de su empresa para activarla.'
)
MENSAJE_SOLO_AGENDA = (
    'La agenda inteligente y el QR para citas están incluidos en los planes '
    'Consultorio y Centro médico. Mejore su plan para activarlos.'
)


def _empresa_del_tenant(tenant_id=None):
    from core.tenant import get_current_tenant_id
    from services.subscriptions import get_empresa_info

    tid = tenant_id if tenant_id is not None else get_current_tenant_id()
    if not tid:
        return {}
    return get_empresa_info(tid) or {}


def tenant_plan(tenant_id=None):
    return (_empresa_del_tenant(tenant_id).get('plan') or '').strip().lower()


def tenant_tipo_empresa(tenant_id=None):
    return (_empresa_del_tenant(tenant_id).get('tipo_empresa') or '').strip().lower()


def tenant_plan_centro_medico(tenant_id=None):
    """Almacén, turnos, emergencias y chat: plan Centro médico o tipo centro de salud."""
    if tenant_plan(tenant_id) == PLAN_CENTRO_MEDICO:
        return True
    return tenant_tipo_empresa(tenant_id) == 'centro_salud'


def tenant_plan_con_agenda(tenant_id=None):
    return tenant_plan(tenant_id) in PLANES_CON_AGENDA


def requiere_plan_centro_medico(view=None, *, api=False):
    """Decorador: bloquea la vista si el tenant no tiene plan Centro médico."""

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if tenant_plan_centro_medico():
                return func(*args, **kwargs)
            es_api = api or (
                request.path.startswith('/api/')
                or (request.accept_mimetypes.best_match(['application/json', 'text/html'])
                    == 'application/json')
            )
            if es_api:
                return jsonify({'error': MENSAJE_SOLO_CENTRO_MEDICO}), 403
            flash(MENSAJE_SOLO_CENTRO_MEDICO, 'warning')
            return redirect(url_for('facturacion_menu'))

        return wrapper

    if view is not None:
        return decorator(view)
    return decorator


def requiere_plan_agenda(view=None, *, api=False):
    """Decorador: bloquea la agenda y el QR si el plan es Independiente."""

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if tenant_plan_con_agenda():
                return func(*args, **kwargs)
            es_api = api or (
                request.path.startswith('/api/')
                or (request.accept_mimetypes.best_match(['application/json', 'text/html'])
                    == 'application/json')
            )
            if es_api:
                return jsonify({'error': MENSAJE_SOLO_AGENDA}), 403
            flash(MENSAJE_SOLO_AGENDA, 'warning')
            return redirect(url_for('facturacion_menu'))

        return wrapper

    if view is not None:
        return decorator(view)
    return decorator


# Un centro de salud siempre usa el plan Centro médico: es el único que
# incluye turnos, emergencias, almacén y mensajería interna.
PLAN_REQUERIDO_POR_TIPO = {'centro_salud': PLAN_CENTRO_MEDICO}

MENSAJE_PLAN_CENTRO_SALUD = (
    'Un centro de salud debe usar el plan Centro médico (hasta 5 usuarios), '
    'que incluye turnos, emergencias, almacén y mensajería interna.'
)


def plan_requerido_para_tipo(tipo_empresa):
    return PLAN_REQUERIDO_POR_TIPO.get((tipo_empresa or '').strip())


def error_plan_para_tipo(tipo_empresa, plan):
    """Mensaje de error si el plan no corresponde al tipo de empresa."""
    requerido = plan_requerido_para_tipo(tipo_empresa)
    if requerido and (plan or '').strip().lower() != requerido:
        return MENSAJE_PLAN_CENTRO_SALUD
    return None


def planes_permitidos_para_tipo(tipo_empresa, planes):
    requerido = plan_requerido_para_tipo(tipo_empresa)
    return [p for p in planes if not requerido or p == requerido]
