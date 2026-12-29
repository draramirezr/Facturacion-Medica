"""Catálogo genérico de ARS para todos los consultorios."""

import re

from core.database import execute_query, execute_update

# Códigos estables. El mismo listado se copia a cada empresa, con su RNC.
ARS_PREDETERMINADAS = (
    ('SENASA', 'SENASA', '401516454'),
    ('HUMANO', 'ARS Humano', '101864427'),
    ('UNIVERSAL', 'ARS Universal', '124005604'),
    ('PRIMERA', 'Primera ARS', '101864427'),
    ('PALIC', 'ARS Palic', '101761581'),
    ('MONUMENTAL', 'ARS Monumental', '130058008'),
    ('GMA', 'ARS GMA', '101024097'),
    ('SEMMA', 'ARS Semma', '401052662'),
    ('RESERVAS', 'ARS Reservas', '430089885'),
    ('FUTURO', 'ARS Futuro', '101557542'),
    ('RENACER', 'ARS Renacer', '101886481'),
    ('CMD', 'ARS CMD', '401501015'),
    ('YUNEN', 'ARS Yunén', '101875887'),
    ('MAPFRE', 'MAPFRE Salud ARS', '101761581'),
    ('APS', 'ARS APS', '101788682'),
)

RNC_ARS_PREDETERMINADAS = {
    codigo: rnc for codigo, _nombre, rnc in ARS_PREDETERMINADAS
}
RNC_ARS_PREDETERMINADAS.update({
    'META': '124032423',
    'SIMAG': '101064129',
})


def rnc_ars_faltante(rnc):
    """True si la ARS no tiene un RNC usable."""
    digitos = re.sub(r'\D', '', str(rnc or ''))
    return (not digitos) or digitos == '000000000'


def sembrar_ars_tenant(tenant_id):
    """Crear las ARS genéricas que falten y completar RNC vacíos del catálogo."""
    if not tenant_id:
        return 0
    try:
        from flask import g, has_app_context
        if has_app_context():
            if getattr(g, '_ars_sembradas_para', None) == tenant_id:
                return 0
            g._ars_sembradas_para = tenant_id
    except RuntimeError:
        pass

    existentes = execute_query(
        'SELECT codigo, rnc FROM ars WHERE tenant_id=%s',
        (tenant_id,),
        fetch='all',
    ) or []
    por_codigo = {fila['codigo']: fila for fila in existentes}
    creadas = 0
    for codigo, nombre, rnc in ARS_PREDETERMINADAS:
        actual = por_codigo.get(codigo)
        if not actual:
            execute_update(
                '''
                INSERT INTO ars (tenant_id, codigo, nombre, rnc, activo)
                VALUES (%s, %s, %s, %s, 1)
                ''',
                (tenant_id, codigo, nombre, rnc),
            )
            creadas += 1
            continue
        if rnc_ars_faltante(actual.get('rnc')):
            _completar_rnc_ars(tenant_id, codigo, rnc)
    codigos_catalogo = {codigo for codigo, _nombre, _rnc in ARS_PREDETERMINADAS}
    for fila in existentes:
        codigo = fila.get('codigo')
        if codigo in codigos_catalogo:
            continue
        rnc = RNC_ARS_PREDETERMINADAS.get(codigo)
        if rnc and rnc_ars_faltante(fila.get('rnc')):
            _completar_rnc_ars(tenant_id, codigo, rnc)
    return creadas


def _completar_rnc_ars(tenant_id, codigo, rnc):
    execute_update(
        '''
        UPDATE ars
        SET rnc=%s
        WHERE tenant_id=%s AND codigo=%s
          AND (
            rnc IS NULL OR TRIM(rnc)='' OR REPLACE(rnc, '0', '')=''
          )
        ''',
        (rnc, tenant_id, codigo),
    )
