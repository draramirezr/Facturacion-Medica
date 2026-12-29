"""Catálogo base de artículos para el almacén de cada centro médico.

La lista sale del Listado de Precios de las Farmacias del Pueblo
(PROMESE/CAL). Solo se conservan producto, grupo y presentación.
"""

import json
import logging
from functools import lru_cache
from pathlib import Path

from core.database import database_transaction, execute_query, execute_update

logger = logging.getLogger(__name__)

CATALOGO_PATH = (
    Path(__file__).resolve().parent.parent / 'data' / 'catalogo_articulos_base.json'
)
PREFIJOS = {'MEDICAMENTO': 'MED', 'MATERIAL': 'MAT'}


def _clave(producto, presentacion):
    return (
        ' '.join(str(producto or '').split()).casefold(),
        ' '.join(str(presentacion or '').split()).casefold(),
    )


@lru_cache(maxsize=1)
def catalogo_articulos_base():
    """Artículos base: producto, grupo, presentación y tipo."""
    datos = json.loads(CATALOGO_PATH.read_text(encoding='utf-8'))
    articulos = []
    vistos = set()
    for fila in datos.get('articulos') or []:
        producto = ' '.join(str(fila.get('producto') or '').split())
        grupo = ' '.join(str(fila.get('grupo') or '').split())
        presentacion = ' '.join(str(fila.get('presentacion') or '').split()) or 'Unidad'
        tipo = str(fila.get('tipo') or 'MEDICAMENTO').strip().upper()
        if tipo not in PREFIJOS or not producto:
            continue
        clave = _clave(producto, presentacion)
        if clave in vistos:
            continue
        vistos.add(clave)
        articulos.append({
            'producto': producto,
            'grupo': grupo,
            'presentacion': presentacion,
            'tipo': tipo,
        })
    return tuple(articulos)


def _usuario_actual_id():
    try:
        from flask_login import current_user
        if getattr(current_user, 'is_authenticated', False):
            return current_user.id
    except Exception:
        return None
    return None


def sembrar_medicamentos_tenant(tenant_id):
    """Copiar al almacén del centro médico los artículos base que falten."""
    if not tenant_id:
        return 0
    try:
        from flask import g, has_app_context
        if has_app_context():
            if getattr(g, '_medicamentos_sembrados_para', None) == tenant_id:
                return 0
    except RuntimeError:
        pass

    from services.plan_features import tenant_plan_centro_medico
    if not tenant_plan_centro_medico(tenant_id):
        return 0

    catalogo = catalogo_articulos_base()
    if not catalogo:
        return 0

    existentes = execute_query(
        '''
        SELECT descripcion, presentacion, unidad
        FROM almacen_articulos
        WHERE tenant_id=%s
        ''',
        (tenant_id,),
        fetch='all',
    ) or []
    claves = {
        _clave(fila.get('descripcion'), fila.get('presentacion') or fila.get('unidad'))
        for fila in existentes
    }
    faltantes = [
        item for item in catalogo
        if _clave(item['producto'], item['presentacion']) not in claves
    ]
    if not faltantes:
        _marcar_sembrado(tenant_id)
        return 0

    siguientes = {'MEDICAMENTO': 1, 'MATERIAL': 1}
    maximos = execute_query(
        '''
        SELECT tipo, COALESCE(MAX(numero), 0) AS maximo
        FROM almacen_articulos
        WHERE tenant_id=%s
        GROUP BY tipo
        ''',
        (tenant_id,),
        fetch='all',
    ) or []
    for fila in maximos:
        tipo = fila.get('tipo')
        if tipo in siguientes:
            siguientes[tipo] = int(fila.get('maximo') or 0) + 1

    usuario_id = _usuario_actual_id()
    creadas = 0
    with database_transaction():
        for item in faltantes:
            tipo = item['tipo']
            numero = siguientes[tipo]
            siguientes[tipo] = numero + 1
            codigo = f'{PREFIJOS[tipo]}-{numero:04d}'
            execute_update(
                '''
                INSERT INTO almacen_articulos (
                    tenant_id, tipo, numero, codigo, descripcion, unidad,
                    grupo, presentacion, existencia, activo, created_by, updated_by
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 0, 1, %s, %s)
                ''',
                (
                    tenant_id, tipo, numero, codigo, item['producto'],
                    item['presentacion'][:30], item['grupo'] or None,
                    item['presentacion'], usuario_id, usuario_id,
                ),
            )
            creadas += 1
    _marcar_sembrado(tenant_id)
    return creadas


def _marcar_sembrado(tenant_id):
    try:
        from flask import g, has_app_context
        if has_app_context():
            g._medicamentos_sembrados_para = tenant_id
    except RuntimeError:
        pass
