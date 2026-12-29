"""Alta y sincronización del usuario que corresponde a cada médico."""

import secrets

from werkzeug.security import generate_password_hash

from core.database import execute_query, execute_update
from services.subscriptions import (
    check_license_available,
    sincronizar_licencias_usadas,
)


def email_usuario_ocupado(email, excluir_usuario_id=None):
    email = (email or '').strip().lower()
    if not email:
        return None
    if excluir_usuario_id:
        return execute_query(
            'SELECT id, tenant_id FROM usuarios WHERE email=%s AND id<>%s',
            (email, excluir_usuario_id),
        )
    return execute_query(
        'SELECT id, tenant_id FROM usuarios WHERE email=%s',
        (email,),
    )


def usuario_de_medico(tenant_id, medico_id):
    return execute_query(
        '''
        SELECT u.id, u.nombre, u.email, u.activo, u.tenant_id
        FROM usuario_medico um
        JOIN usuarios u
          ON u.id=um.usuario_id AND u.tenant_id=um.tenant_id
        WHERE um.tenant_id=%s AND um.medico_id=%s
        ''',
        (tenant_id, medico_id),
    )


def _rol_medico(tenant_id):
    from services.tenant_roles import asegurar_roles_del_tenant

    asegurar_roles_del_tenant(tenant_id)
    return execute_query(
        '''
        SELECT id FROM roles
        WHERE tenant_id=%s AND nombre=%s AND activo=1
        ''',
        (tenant_id, 'Médico'),
    )


def crear_usuario_para_medico(tenant_id, medico_id, nombre, email):
    """Crea el usuario Médico, lo vincula y deja la activación pendiente."""
    from routes.users_roles import asignar_rol_y_medico, perfil_legacy_para_rol
    from services.account_activation import registrar_activacion_pendiente

    email = (email or '').strip().lower()
    nombre_usuario = (nombre or '').strip()[:100]
    if not tenant_id or not medico_id or not nombre_usuario or not email:
        raise ValueError('Faltan datos para crear el usuario del médico.')
    if usuario_de_medico(tenant_id, medico_id):
        raise ValueError('Este médico ya tiene un usuario vinculado.')
    if email_usuario_ocupado(email):
        raise ValueError('Ya existe un usuario con ese correo.')
    licencia_ok, _, mensaje = check_license_available(tenant_id)
    if not licencia_ok:
        raise ValueError(mensaje)
    rol = _rol_medico(tenant_id)
    if not rol:
        raise ValueError('No se encontró el rol Médico de la empresa.')

    usuario_id = execute_update(
        '''
        INSERT INTO usuarios (
            tenant_id, nombre, email, password_hash, perfil, activo,
            password_temporal
        ) VALUES (%s, %s, %s, %s, %s, 1, 1)
        ''',
        (
            tenant_id,
            nombre_usuario,
            email,
            generate_password_hash(secrets.token_urlsafe(32)),
            perfil_legacy_para_rol('Médico'),
        ),
    )
    if not usuario_id:
        raise RuntimeError('No se pudo crear el usuario del médico.')
    try:
        asignar_rol_y_medico(usuario_id, tenant_id, rol['id'], medico_id)
        token = registrar_activacion_pendiente(usuario_id, tenant_id)
    except Exception:
        execute_update(
            'DELETE FROM usuarios WHERE id=%s AND tenant_id=%s',
            (usuario_id, tenant_id),
        )
        raise
    sincronizar_licencias_usadas(tenant_id)
    return usuario_id, token


def actualizar_usuario_de_medico(tenant_id, medico_id, nombre, email):
    usuario = usuario_de_medico(tenant_id, medico_id)
    if not usuario:
        return None
    email = (email or '').strip().lower()
    if email_usuario_ocupado(email, excluir_usuario_id=usuario['id']):
        raise ValueError('Ya existe un usuario con ese correo.')
    execute_update(
        '''
        UPDATE usuarios
        SET nombre=%s, email=%s
        WHERE id=%s AND tenant_id=%s
        ''',
        ((nombre or '').strip()[:100], email, usuario['id'], tenant_id),
    )
    return usuario['id']


def _usuario_es_administrador(usuario_id, tenant_id):
    from routes.users_roles import usuario_tiene_permiso_db

    return usuario_tiene_permiso_db(usuario_id, tenant_id, 'roles.editar')


def desactivar_usuario_de_medico(tenant_id, medico_id):
    """Libera la licencia del médico, salvo que el usuario administre la empresa."""
    usuario = usuario_de_medico(tenant_id, medico_id)
    if not usuario:
        sincronizar_licencias_usadas(tenant_id)
        return
    if _usuario_es_administrador(usuario['id'], tenant_id):
        sincronizar_licencias_usadas(tenant_id)
        return
    execute_update(
        'UPDATE usuarios SET activo=0 WHERE id=%s AND tenant_id=%s',
        (usuario['id'], tenant_id),
    )
    sincronizar_licencias_usadas(tenant_id)


def reactivar_usuario_de_medico(tenant_id, medico_id, nombre, email):
    usuario = usuario_de_medico(tenant_id, medico_id)
    if not usuario:
        return crear_usuario_para_medico(tenant_id, medico_id, nombre, email)
    if usuario.get('activo'):
        actualizar_usuario_de_medico(tenant_id, medico_id, nombre, email)
        return usuario['id'], None
    licencia_ok, _, mensaje = check_license_available(tenant_id)
    if not licencia_ok:
        raise ValueError(mensaje)
    actualizar_usuario_de_medico(tenant_id, medico_id, nombre, email)
    execute_update(
        'UPDATE usuarios SET activo=1 WHERE id=%s AND tenant_id=%s',
        (usuario['id'], tenant_id),
    )
    sincronizar_licencias_usadas(tenant_id)
    return usuario['id'], None
