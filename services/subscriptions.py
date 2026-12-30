"""Consultas y mantenimiento de suscripciones y licencias de empresa."""

import logging
from datetime import date, datetime, timedelta

from core.database import execute_query, execute_update
from core.tenant import get_current_tenant_id

logger = logging.getLogger(__name__)

DIAS_GRACIA_PLAN = 7


def _medicos_que_cuentan_licencia_sql():
    """Médicos de guía (Ejemplo) no consumen cupo de licencia."""
    return """
        SELECT COUNT(*) AS total FROM medicos
        WHERE tenant_id=%s AND activo=1
          AND nombre NOT LIKE '(Ejemplo)%%'
    """


def contar_medicos_licencia(tenant_id):
    fila = execute_query(_medicos_que_cuentan_licencia_sql(), (tenant_id,))
    return int((fila or {}).get('total') or 0)


def contar_usuarios_activos(tenant_id):
    fila = execute_query(
        """
        SELECT COUNT(*) AS total FROM usuarios
        WHERE tenant_id=%s AND activo=1
        """,
        (tenant_id,),
    )
    return int((fila or {}).get('total') or 0)


def centro_permite_medicos_sin_usuario(tenant_id):
    """En centro de salud el médico puede existir sin usuario y sin licencia."""
    fila = execute_query(
        """
        SELECT plan, tipo_empresa
        FROM empresas WHERE id=%s
        """,
        (tenant_id,),
    ) or {}
    plan = (fila.get('plan') or '').strip().lower()
    tipo = (fila.get('tipo_empresa') or '').strip().lower()
    return plan == 'empresarial' or tipo == 'centro_salud'


def licencias_ocupadas(tenant_id):
    """Consultorio e independiente: el cupo sigue al mayor entre médicos y usuarios.
    Centro de salud: solo cuentan los usuarios activos."""
    usuarios = contar_usuarios_activos(tenant_id)
    if centro_permite_medicos_sin_usuario(tenant_id):
        return usuarios
    return max(contar_medicos_licencia(tenant_id), usuarios)


def sincronizar_licencias_usadas(tenant_id):
    if not tenant_id:
        return 0
    usados = licencias_ocupadas(tenant_id)
    execute_update(
        'UPDATE empresas SET licencias_usadas=%s WHERE id=%s',
        (usados, tenant_id),
    )
    return usados


def _empresa_licencias(tenant_id):
    return execute_query(
        """
        SELECT licencias_totales
        FROM empresas WHERE id=%s AND estado='activo'
        """,
        (tenant_id,),
    )


def check_cupo_usuario(tenant_id):
    """Un usuario activo consume una licencia. Retorna (ok, mensaje)."""
    empresa = _empresa_licencias(tenant_id)
    if not empresa:
        return False, 'Empresa no encontrada o inactiva'
    totales = int(empresa['licencias_totales'] or 0)
    if totales <= 0:
        return False, 'La empresa no tiene licencias configuradas'
    usuarios = contar_usuarios_activos(tenant_id)
    if usuarios >= totales:
        return (
            False,
            f'No hay licencias disponibles ({usuarios}/{totales} en uso)',
        )
    return True, f'{totales - usuarios} licencias disponibles'


def check_medico_catalog_limit(tenant_id):
    """
    Consultorio e independiente: cada médico es un usuario y consume una licencia.
    Centro de salud: el catálogo de médicos no tiene tope; la licencia se exige
    solo cuando el médico usará el sistema.
    Retorna (ok, usados, totales, mensaje).
    """
    empresa = _empresa_licencias(tenant_id)
    if not empresa:
        return False, 0, 0, 'Empresa no encontrada o inactiva'
    totales = int(empresa['licencias_totales'] or 0)
    if totales <= 0:
        return False, 0, 0, 'La empresa no tiene licencias configuradas'
    if centro_permite_medicos_sin_usuario(tenant_id):
        usuarios = sincronizar_licencias_usadas(tenant_id)
        return (
            True,
            usuarios,
            totales,
            'Puede registrar médicos sin límite. Solo quienes usen el sistema consumen una licencia.',
        )
    usados = contar_medicos_licencia(tenant_id)
    usuarios = contar_usuarios_activos(tenant_id)
    sincronizar_licencias_usadas(tenant_id)
    if usados > totales:
        return (
            False,
            usados,
            totales,
            f'Este centro tiene {usados} médicos activos y solo {totales} licencias. '
            'Cada médico consume una licencia. Desactiva médicos o amplía el plan.',
        )
    if usados >= totales:
        return (
            False,
            usados,
            totales,
            f'Has alcanzado el límite de médicos ({usados}/{totales} licencias). '
            'Solicite más licencias a soporte o al administrador de su plan.',
        )
    if usuarios >= totales:
        return (
            False,
            usados,
            totales,
            f'No hay licencias disponibles para crear el usuario del médico '
            f'({usuarios}/{totales} en uso). Cada médico consume una licencia.',
        )
    restantes = totales - max(usados, usuarios)
    return (
        True,
        usados,
        totales,
        f'{restantes} cupo(s) disponible(s) para registrar médicos',
    )


def check_license_available(tenant_id):
    empresa = _empresa_licencias(tenant_id)
    if not empresa:
        return False, 0, 'Empresa no encontrada o inactiva'
    totales = int(empresa['licencias_totales'] or 0)
    usados = sincronizar_licencias_usadas(tenant_id)
    disponibles = totales - usados
    if disponibles <= 0:
        return (
            False,
            0,
            f'No hay licencias disponibles ({usados}/{totales} en uso)',
        )
    return True, disponibles, f'{disponibles} licencias disponibles'


def get_empresa_info(tenant_id=None):
    tenant_id = get_current_tenant_id() if tenant_id is None else tenant_id
    if not tenant_id:
        return None
    from services.catalogos_ars import sembrar_ars_tenant

    sembrar_ars_tenant(tenant_id)
    return execute_query('SELECT * FROM empresas WHERE id=%s', (tenant_id,))


def _hoy():
    return date.today()


def _como_fecha(valor):
    if valor is None or valor == '':
        return None
    if isinstance(valor, datetime):
        return valor.date()
    if isinstance(valor, date):
        return valor
    try:
        return datetime.strptime(str(valor)[:10], '%Y-%m-%d').date()
    except ValueError:
        return None


def es_dia_habil(fecha):
    fecha = _como_fecha(fecha)
    return bool(fecha and fecha.weekday() < 5)


def sumar_dias_habiles(fecha, dias):
    """Avanza ``dias`` días hábiles después de ``fecha``. Sábado y domingo no cuentan."""
    actual = _como_fecha(fecha)
    if not actual:
        return None
    restantes = int(dias)
    while restantes > 0:
        actual += timedelta(days=1)
        if es_dia_habil(actual):
            restantes -= 1
    return actual


def fecha_limite_acceso_plan(fecha_fin):
    """Último día de acceso: la fecha de fin más 7 días hábiles."""
    return sumar_dias_habiles(fecha_fin, DIAS_GRACIA_PLAN)


def dias_habiles_gracia_restantes(fecha_fin, hoy=None):
    fecha_fin = _como_fecha(fecha_fin)
    hoy = _como_fecha(hoy) or date.today()
    limite = fecha_limite_acceso_plan(fecha_fin)
    if not fecha_fin or not limite or hoy <= fecha_fin or hoy > limite:
        return 0
    restantes = 0
    actual = hoy
    while actual <= limite:
        if es_dia_habil(actual):
            restantes += 1
        actual += timedelta(days=1)
    return restantes


def plan_en_gracia(fecha_fin, hoy=None):
    fecha_fin = _como_fecha(fecha_fin)
    hoy = _como_fecha(hoy) or date.today()
    limite = fecha_limite_acceso_plan(fecha_fin)
    return bool(fecha_fin and limite and fecha_fin < hoy <= limite)


def plan_debe_bloquearse(fecha_fin, hoy=None):
    fecha_fin = _como_fecha(fecha_fin)
    hoy = _como_fecha(hoy) or date.today()
    limite = fecha_limite_acceso_plan(fecha_fin)
    return bool(fecha_fin and limite and hoy > limite)


def inactivar_demos_vencidos():
    """El demo de 7 días se apaga solo al vencer."""
    try:
        pendientes = execute_query(
            """
            SELECT COUNT(*) AS total FROM empresas
            WHERE es_demo=1 AND estado='activo' AND fecha_fin<CURDATE()
            """
        ) or {}
        total = int(pendientes.get('total') or 0)
        if total:
            execute_update(
                """
                UPDATE empresas SET estado='inactivo'
                WHERE es_demo=1 AND estado='activo' AND fecha_fin<CURDATE()
                """
            )
        return total
    except Exception as error:
        logger.error('Error inactivando demos vencidos: %s', error)
        return 0


def verificar_suscripciones_vencidas():
    try:
        inactivar_demos_vencidos()
        from services.plan_upgrades import vencer_upgrades_sin_pago

        vencer_upgrades_sin_pago()
        hoy = _hoy()
        empresas = execute_query(
            """
            SELECT id, fecha_fin, estado
            FROM empresas
            WHERE IFNULL(es_demo, 0)=0
              AND fecha_fin IS NOT NULL
              AND estado IN ('activo', 'suspendido')
            """,
            fetch='all',
        ) or []
        suspendidas = 0
        for empresa in empresas:
            fecha_fin = _como_fecha(empresa.get('fecha_fin'))
            if not fecha_fin:
                continue
            estado = (empresa.get('estado') or '').strip().lower()
            if estado == 'activo' and plan_debe_bloquearse(fecha_fin, hoy):
                execute_update(
                    """
                    UPDATE empresas SET estado='suspendido'
                    WHERE id=%s AND estado='activo' AND IFNULL(es_demo, 0)=0
                    """,
                    (empresa['id'],),
                )
                suspendidas += 1
            elif (
                estado == 'suspendido'
                and fecha_fin < hoy
                and not plan_debe_bloquearse(fecha_fin, hoy)
            ):
                execute_update(
                    """
                    UPDATE empresas SET estado='activo'
                    WHERE id=%s AND estado='suspendido' AND IFNULL(es_demo, 0)=0
                    """,
                    (empresa['id'],),
                )
        return suspendidas
    except Exception as error:
        logger.error('Error verificando suscripciones: %s', error)
        return 0


def get_dias_restantes_suscripcion(tenant_id=None):
    empresa = get_empresa_info(tenant_id)
    if not empresa:
        return 0, 'error', 'Empresa no encontrada'
    if not empresa.get('fecha_fin'):
        return 9999, 'sin_fecha', 'Sin fecha de vencimiento'
    fecha_fin = _como_fecha(empresa['fecha_fin'])
    if not fecha_fin:
        return 9999, 'sin_fecha', 'Sin fecha de vencimiento'
    dias = (fecha_fin - date.today()).days
    if plan_en_gracia(fecha_fin):
        restantes = dias_habiles_gracia_restantes(fecha_fin)
        return (
            dias,
            'gracia',
            f'Plan vencido. Quedan {restantes} día(s) hábil(es) de acceso',
        )
    if dias < 0:
        return dias, 'vencida', f'Suscripción vencida hace {abs(dias)} días'
    if dias <= 7:
        return dias, 'urgente', f'Vence en {dias} días - URGENTE'
    if dias <= 30:
        return dias, 'proximo', f'Vence en {dias} días'
    return dias, 'vigente', f'{dias} días restantes'
