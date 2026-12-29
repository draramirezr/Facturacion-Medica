"""Estado activo/inactivo de pacientes. Los registros no se eliminan."""

from core.database import execute_query, execute_update

_COLUMNAS_ASEGURADAS = False


def asegurar_columnas_estado_paciente():
    """Agregar columnas de inactivación si la base todavía no las tiene."""
    global _COLUMNAS_ASEGURADAS
    if _COLUMNAS_ASEGURADAS:
        return
    columnas = execute_query('SHOW COLUMNS FROM pacientes', fetch='all') or []
    existentes = {columna['Field'] for columna in columnas}
    definiciones = (
        ('activo', 'TINYINT(1) NOT NULL DEFAULT 1'),
        ('nota_inactivacion', 'TEXT NULL'),
        ('inactivado_en', 'DATETIME NULL'),
        ('inactivado_por', 'INT NULL'),
    )
    for nombre, definicion in definiciones:
        if nombre not in existentes:
            execute_update(
                f'ALTER TABLE pacientes ADD COLUMN `{nombre}` {definicion}'
            )
    _COLUMNAS_ASEGURADAS = True


def paciente_esta_activo(paciente):
    if not paciente:
        return False
    return int(paciente.get('activo', 1) or 0) == 1


def nota_inactivacion_valida(nota):
    texto = (nota or '').strip()
    if len(texto) < 5:
        return None
    return texto[:2000]
