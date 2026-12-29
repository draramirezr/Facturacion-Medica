"""La demo nace sin RNC/cédula y el primer ingreso debe pedirlos."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

import app as app_module
from services import onboarding


class OnboardingPerfilTests(unittest.TestCase):
    def _usuario(self, tenant_id=22):
        return SimpleNamespace(is_authenticated=True, tenant_id=tenant_id)

    def test_medico_demo_sin_cedula_queda_pendiente(self):
        consultas = [
            {'tipo_empresa': 'medico', 'rnc': None, 'direccion': None},
            None,
        ]
        with app_module.app.app_context(), patch.object(
            onboarding, 'execute_query', side_effect=consultas,
        ):
            self.assertEqual(
                onboarding.perfil_inicial_pendiente(self._usuario()),
                'medico',
            )

    def test_medico_con_ejemplo_y_sin_rnc_sigue_pendiente(self):
        consultas = [
            {'tipo_empresa': 'medico', 'rnc': '', 'direccion': None},
            None,
        ]
        with app_module.app.app_context(), patch.object(
            onboarding, 'execute_query', side_effect=consultas,
        ):
            self.assertEqual(
                onboarding.perfil_inicial_pendiente(self._usuario()),
                'medico',
            )

    def test_medico_completo_puede_operar(self):
        consultas = [
            {'tipo_empresa': 'medico', 'rnc': '00111956884', 'direccion': None},
            {'id': 9},
        ]
        with app_module.app.app_context(), patch.object(
            onboarding, 'execute_query', side_effect=consultas,
        ):
            self.assertIsNone(onboarding.perfil_inicial_pendiente(self._usuario()))

    def test_centro_demo_sin_rnc_queda_pendiente(self):
        consultas = [
            {'tipo_empresa': 'centro_salud', 'rnc': None, 'direccion': None},
        ]
        with app_module.app.app_context(), patch.object(
            onboarding, 'execute_query', side_effect=consultas,
        ):
            self.assertEqual(
                onboarding.perfil_inicial_pendiente(self._usuario()),
                'centro',
            )

    def test_centro_completo_puede_operar(self):
        consultas = [
            {
                'tipo_empresa': 'centro_salud',
                'rnc': '131472232',
                'direccion': 'Calle Primera 10',
            },
        ]
        with app_module.app.app_context(), patch.object(
            onboarding, 'execute_query', side_effect=consultas,
        ):
            self.assertIsNone(onboarding.perfil_inicial_pendiente(self._usuario()))

    def test_registro_publico_no_pide_rnc_ni_cedula(self):
        html = (
            __import__('pathlib').Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'registro.html'
        ).read_text(encoding='utf-8')
        self.assertNotIn('name="rnc"', html)
        self.assertNotIn('name="cedula"', html)
