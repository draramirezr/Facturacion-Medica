import unittest
from pathlib import Path
from unittest.mock import patch

import app as app_module
import routes.turnos_screens as turnos_routes
from auth.decorators import permission_required
from auth.helpers import (
    destino_inicio_sesion,
    usuario_es_administrador,
    usuario_es_dueno_software,
    usuario_es_medico_operativo,
)
from rbac_catalog import PERMISOS_ROLES_SISTEMA, TODOS_LOS_PERMISOS
from turnos import EstadoTurno, transicion_permitida, validar_transicion


class RbacCatalogTests(unittest.TestCase):
    def test_system_roles_reference_only_known_permissions(self):
        for permissions in PERMISOS_ROLES_SISTEMA.values():
            self.assertTrue(set(permissions).issubset(TODOS_LOS_PERMISOS))

    def test_user_prefers_assigned_rbac_permissions(self):
        user = app_module.User(
            7,
            'Prueba',
            'prueba@example.com',
            'Administrador',
            permissions={'pacientes.ver'},
            rbac_roles={'Rol limitado'},
            rbac_role_count=1,
        )
        self.assertTrue(user.has_permission('pacientes.ver'))
        self.assertFalse(user.has_permission('roles.editar'))

    def test_legacy_user_keeps_profile_permissions_until_migrated(self):
        user = app_module.User(
            8,
            'Legacy',
            'legacy@example.com',
            'Administrador',
        )
        self.assertTrue(user.has_permission('roles.editar'))

    def test_admin_linked_to_doctor_is_not_operative_doctor(self):
        admin = app_module.User(
            9,
            'Admin',
            'admin@facturacion.com',
            'Administrador',
            permissions=TODOS_LOS_PERMISOS,
            rbac_roles=('Administrador',),
            rbac_role_count=1,
            medico_id=44,
        )
        self.assertTrue(usuario_es_administrador(admin))
        self.assertFalse(usuario_es_medico_operativo(admin))
        self.assertTrue(admin.has_permission('usuarios.ver'))

        medico = app_module.User(
            11,
            'Médico',
            'medico.general@arsflow.local',
            'Médico',
            permissions=PERMISOS_ROLES_SISTEMA['Médico'],
            rbac_roles=('Médico',),
            rbac_role_count=1,
            medico_id=22,
        )
        self.assertTrue(usuario_es_medico_operativo(medico))
        with patch(
            'services.plan_features.tenant_plan_centro_medico',
            return_value=True,
        ):
            self.assertEqual(destino_inicio_sesion(medico), 'turnos_mi_cola')
        # Sin plan Centro médico, Mi cola no existe: va al inicio (evita bucle).
        with patch(
            'services.plan_features.tenant_plan_centro_medico',
            return_value=False,
        ):
            self.assertEqual(destino_inicio_sesion(medico), 'facturacion_menu')
        self.assertTrue(medico.has_permission('historia_clinica.ver'))
        self.assertFalse(medico.has_permission('facturacion.ver'))
        self.assertFalse(medico.has_permission('reportes.ver'))

        plantilla_360 = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'facturacion'
            / 'paciente_360.html'
        ).read_text(encoding='utf-8')
        self.assertIn('ver_facturacion', plantilla_360)
        self.assertIn('data-bs-target="#invoices"', plantilla_360)

        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'base.html'
        ).read_text(encoding='utf-8')
        self.assertNotIn(
            "current_user.medico_id and can('turnos.cola_propia')",
            plantilla,
        )
        self.assertIn('can(\'usuarios.ver\') or es_administrador', plantilla)
        self.assertIn(
            "or can('historia_clinica.ver')",
            plantilla,
        )
        # Vista 360 se abre desde la lista de pacientes, no desde el menú.
        self.assertNotIn("url_for('facturacion_reporte_pacientes_360')", plantilla)
        lista_pacientes = (
            Path(app_module.__file__).resolve().parent
            / 'templates' / 'facturacion' / 'pacientes.html'
        ).read_text(encoding='utf-8')
        self.assertIn('Vista 360', lista_pacientes)

        lista_roles = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'roles'
            / 'lista.html'
        ).read_text(encoding='utf-8')
        self.assertIn("url_for('admin_roles_editar', rol_id=rol['id'])", lista_roles)
        self.assertNotIn("not rol['es_sistema'] and can('roles.editar')", lista_roles)

    def test_doctor_queue_shows_todays_appointments(self):
        from routes.turnos_screens import resumen_citas_medico_hoy

        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'turnos'
            / 'mi_cola.html'
        ).read_text(encoding='utf-8')
        self.assertIn('Citas de hoy', plantilla)
        self.assertIn('cola-medico.js', plantilla)
        self.assertIn('en_cola', plantilla)
        self.assertIn('Confirmada', plantilla)
        self.assertEqual(
            resumen_citas_medico_hoy([
                {'estado': 'Programada', 'en_cola': False},
                {'estado': 'Confirmada', 'en_cola': False},
                {'estado': 'Confirmada', 'en_cola': True},
            ]),
            {
                'agendadas': 1,
                'confirmadas': 1,
                'en_cola': 1,
                'total': 3,
            },
        )


class DuenoSoftwareTests(unittest.TestCase):
    def test_owner_is_not_a_tenant_admin(self):
        owner = app_module.User(
            1,
            'Dueño',
            'dueno@clinicrd.com',
            'Administrador',
            tenant_id=None,
        )
        tenant_admin = app_module.User(
            2,
            'Admin',
            'admin@facturacion.com',
            'Administrador',
            tenant_id=1,
            rbac_roles=('Administrador',),
            rbac_role_count=1,
        )
        self.assertTrue(usuario_es_dueno_software(owner))
        self.assertTrue(usuario_es_administrador(owner))
        self.assertEqual(destino_inicio_sesion(owner), 'plataforma_dashboard')
        self.assertFalse(usuario_es_dueno_software(tenant_admin))
        self.assertTrue(usuario_es_administrador(tenant_admin))
        self.assertEqual(destino_inicio_sesion(tenant_admin), 'facturacion_menu')

    def test_owner_cannot_open_tenant_modules(self):
        owner = app_module.User(
            3,
            'Dueño',
            'dueno@clinicrd.com',
            'Administrador',
            tenant_id=None,
        )

        @permission_required('pacientes.ver')
        def ver_pacientes():
            return 'consultorio'

        with app_module.app.test_request_context('/facturacion/pacientes'):
            with patch('auth.decorators.current_user', owner):
                response = ver_pacientes()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith('/admin/empresas'))

    def test_shell_hides_clinic_nav_for_owner(self):
        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'base.html'
        ).read_text(encoding='utf-8')
        self.assertIn('{% if es_dueno_software %}', plantilla)
        self.assertIn('Dueño de ClinicRD', plantilla)
        self.assertIn('nav-plataforma', plantilla)
        self.assertIn('{% if not es_dueno_software %}', plantilla)
        self.assertLess(
            plantilla.find('{% if not es_dueno_software %}'),
            plantilla.find('ars-help-card'),
        )


class QueueDomainTests(unittest.TestCase):
    def test_expected_transitions(self):
        self.assertTrue(transicion_permitida('EnEspera', 'Llamado'))
        self.assertTrue(transicion_permitida('Llamado', 'EnConsulta'))
        self.assertTrue(transicion_permitida('EnConsulta', 'Atendido'))
        self.assertTrue(transicion_permitida('NoPresente', 'EnEspera'))

    def test_skipping_call_is_rejected(self):
        with self.assertRaises(ValueError):
            validar_transicion('EnEspera', 'EnConsulta')

    def test_terminal_turn_cannot_restart(self):
        for status in (EstadoTurno.Atendido, EstadoTurno.Anulado):
            with self.assertRaises(ValueError):
                validar_transicion(status, EstadoTurno.EnEspera)

    def test_doctor_cannot_open_reception_queue_directly(self):
        doctor = app_module.User(
            10,
            'Doctora',
            'doctora@example.com',
            'Registro de Facturas',
            permissions=PERMISOS_ROLES_SISTEMA['Médico'],
            rbac_roles={'Médico'},
            rbac_role_count=1,
            medico_id=22,
        )
        # Vista sin decoradores (login, permiso y plan Centro médico).
        handler = turnos_routes.turnos_recepcion
        while hasattr(handler, '__wrapped__'):
            handler = handler.__wrapped__
        with app_module.app.test_request_context('/turnos'):
            with patch.object(turnos_routes, 'current_user', doctor):
                response = handler()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith('/turnos/mi-cola'))


class PublicDisplayTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config.update(TESTING=True)
        self.client = app_module.app.test_client()

    @patch('routes.turnos_screens.execute_query')
    @patch('routes.turnos_screens.resolver_pantalla_por_token')
    def test_feed_never_exposes_patient_data(self, resolve_screen, query):
        resolve_screen.return_value = {'tenant_id': 9, 'medico_id': None}
        query.return_value = [
            {
                'numero': 12,
                'estado': 'Llamado',
                'posicion': 1,
                'medico': 'Dra. Rivera',
                'especialidad': 'Cardiología',
            },
            {
                'numero': 13,
                'estado': 'EnEspera',
                'posicion': 2,
                'medico': 'Dra. Rivera',
                'especialidad': 'Cardiología',
            },
        ]
        response = self.client.get('/api/sala/token-de-prueba')
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload['colas'][0]['actual'], '012')
        self.assertEqual(payload['colas'][0]['siguiente'], '013')
        self.assertNotIn('paciente', response.get_data(as_text=True).lower())
        self.assertEqual(query.call_args.args[1], [9])

    @patch('routes.turnos_screens.resolver_pantalla_por_token', return_value=None)
    def test_revoked_token_returns_not_found(self, _resolve_screen):
        response = self.client.get('/api/sala/revocado')
        self.assertEqual(response.status_code, 404)


if __name__ == '__main__':
    unittest.main()
