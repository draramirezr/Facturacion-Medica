"""Agenda inteligente y QR: solo planes Consultorio y Centro médico."""

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import app as app_module
import routes.appointments as appointments
import routes.cita_qr as cita_qr
from services.plan_features import (
    PLANES_CON_AGENDA,
    tenant_plan_con_agenda,
)


TENANT_ID = 9


class PlanAgendaTests(unittest.TestCase):
    def test_planes_con_agenda(self):
        self.assertEqual(PLANES_CON_AGENDA, frozenset({'profesional', 'empresarial'}))
        with patch(
            'services.plan_features.tenant_plan',
            side_effect=lambda tenant_id=None: {
                1: 'basico',
                2: 'profesional',
                3: 'empresarial',
            }.get(tenant_id, ''),
        ):
            self.assertFalse(tenant_plan_con_agenda(1))
            self.assertTrue(tenant_plan_con_agenda(2))
            self.assertTrue(tenant_plan_con_agenda(3))

    def test_agenda_exige_plan_consultorio_o_centro(self):
        usuario = app_module.User(
            5, 'Admin', 'admin@example.test', 'Administrador',
            tenant_id=TENANT_ID, permissions=set(),
            rbac_roles={'Administrador'}, rbac_role_count=1,
        )
        with app_module.app.test_request_context('/facturacion/citas'), \
                patch('flask_login.utils._get_user', return_value=usuario), \
                patch('services.plan_features.tenant_plan_con_agenda', return_value=False):
            respuesta = appointments.facturacion_citas()
        self.assertEqual(respuesta.status_code, 302)
        self.assertNotIn('login', respuesta.location)
        self.assertTrue(respuesta.location.endswith('/facturacion'))

    def test_qr_exige_plan_consultorio_o_centro(self):
        usuario = app_module.User(
            5, 'Admin', 'admin@example.test', 'Administrador',
            tenant_id=TENANT_ID, permissions=set(),
            rbac_roles={'Administrador'}, rbac_role_count=1,
        )
        with app_module.app.test_request_context('/facturacion/citas/qr'), \
                patch('flask_login.utils._get_user', return_value=usuario), \
                patch('services.plan_features.tenant_plan_con_agenda', return_value=False):
            respuesta = cita_qr.facturacion_citas_qr()
        self.assertEqual(respuesta.status_code, 302)
        self.assertTrue(respuesta.location.endswith('/facturacion'))

    def test_qr_publico_bloquea_plan_independiente(self):
        enlace = {
            'id': 1,
            'tenant_id': TENANT_ID,
            'medico_id': None,
            'nombre': 'Consultorio',
        }
        with app_module.app.test_request_context('/agendar/token-de-prueba-largo-ok'), \
                patch.object(cita_qr, 'obtener_enlace_por_token', return_value=enlace), \
                patch.object(cita_qr, 'tenant_plan_con_agenda', return_value=False), \
                patch.object(
                    cita_qr, 'render_template', return_value='invalido',
                ) as plantilla:
            respuesta = cita_qr.cita_agendar_publica('token-de-prueba-largo-ok')
        self.assertEqual(respuesta, 'invalido')
        self.assertTrue(plantilla.call_args.kwargs.get('invalido'))

    def test_web_mueve_agenda_a_consultorio(self):
        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'inicio.html'
        ).read_text(encoding='utf-8')
        independiente = plantilla.split('data-plan="basico"', 1)[1].split(
            'data-plan="profesional"', 1
        )[0]
        consultorio = plantilla.split('data-plan="profesional"', 1)[1].split(
            'data-plan="empresarial"', 1
        )[0]
        self.assertNotIn('Agenda inteligente + QR para citas', independiente)
        self.assertIn('Agenda inteligente + QR para citas', consultorio)
        menu = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'base.html'
        ).read_text(encoding='utf-8')
        self.assertIn('plan_agenda and can(\'citas.ver\')', menu)


if __name__ == '__main__':
    unittest.main()
