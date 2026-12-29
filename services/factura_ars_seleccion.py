"""Selección de pendientes para una factura ARS."""

from core.database import execute_query
from routes.support import validate_int


def ids_desde_valores(valores):
    ids = []
    for valor in valores or []:
        for parte in str(valor).split(','):
            numero = validate_int(parte.strip(), min_value=1, default=None)
            if numero and numero not in ids:
                ids.append(numero)
    return ids


def seleccion_pendientes_para_factura(tenant_id, valores):
    """Valida que los registros existan, estén pendientes y sean de una sola ARS."""
    ids = ids_desde_valores(valores)
    if not ids:
        return None, 'Seleccione al menos un registro pendiente.'

    placeholders = ','.join(['%s'] * len(ids))
    filas = execute_query(
        f'''
        SELECT id, ars_id, estado
        FROM pacientes_pendientes
        WHERE tenant_id = %s AND id IN ({placeholders})
        ''',
        tuple([tenant_id] + ids),
        fetch='all',
    ) or []
    if len(filas) != len(ids):
        return None, 'Uno o más registros no están disponibles.'

    if any((fila.get('estado') or '').strip().lower() != 'pendiente' for fila in filas):
        return None, 'Solo se pueden facturar registros pendientes.'

    ars_ids = {fila.get('ars_id') for fila in filas}
    if None in ars_ids or len(ars_ids) != 1:
        return None, 'Seleccione registros de una sola ARS. La factura es por ARS.'

    return {'ars_id': next(iter(ars_ids)), 'ids': ids}, None
