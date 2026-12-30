"""Consultorio: cada médico es un usuario y una licencia. Centro: solo el usuario."""

import unittest
from unittest.mock import patch

from services import subscriptions


class LicenciasMedicosTests(unittest.TestCase):
    def _consultas(self, totales, medicos, usuarios):
        def fake_query(sql, params=None, fetch='one'):
            if 'FROM empresas' in sql:
                return {'licencias_totales': totales}
            if 'FROM medicos' in sql:
                return {'total': medicos}
            if 'FROM usuarios' in sql:
                return {'total': usuarios}
            return None
        return fake_query

    def test_no_permite_mas_medicos_que_licencias(self):
        with patch.object(
            subscriptions, 'execute_query', side_effect=self._consultas(3, 14, 15),
        ), patch.object(subscriptions, 'execute_update', return_value=1):
            ok, usados, cupo, mensaje = subscriptions.check_medico_catalog_limit(1)
        self.assertFalse(ok)
        self.assertEqual(usados, 14)
        self.assertEqual(cupo, 3)
        self.assertIn('14', mensaje)
        self.assertIn('3', mensaje)

    def test_crear_medico_exige_licencia_para_su_usuario(self):
        with patch.object(
            subscriptions, 'execute_query', side_effect=self._consultas(3, 2, 3),
        ), patch.object(subscriptions, 'execute_update', return_value=1):
            ok, usados, cupo, mensaje = subscriptions.check_medico_catalog_limit(1)
        self.assertFalse(ok)
        self.assertEqual((usados, cupo), (2, 3))
        self.assertIn('usuario del médico', mensaje)

    def test_licencias_disponibles_usan_el_conteo_real(self):
        with patch.object(
            subscriptions, 'execute_query', side_effect=self._consultas(3, 2, 2),
        ), patch.object(subscriptions, 'execute_update', return_value=1) as update:
            ok, disponibles, mensaje = subscriptions.check_license_available(1)
        self.assertTrue(ok)
        self.assertEqual(disponibles, 1)
        self.assertIn('1 licencias disponibles', mensaje)
        update.assert_called()
        self.assertEqual(update.call_args.args[1], (2, 1))

    def test_alta_de_medico_crea_su_usuario(self):
        from pathlib import Path

        raiz = Path(__file__).resolve().parents[1]
        fuente = (raiz / 'routes/catalogs.py').read_text(encoding='utf-8')
        self.assertIn('crear_usuario_para_medico', fuente)
        self.assertIn('usa_sistema', fuente)
        servicio = (raiz / 'services/medico_usuarios.py').read_text(encoding='utf-8')
        self.assertIn('INSERT INTO usuarios', servicio)
        self.assertIn('asignar_rol_y_medico', servicio)
        formulario = (raiz / 'templates/facturacion/medicos_form.html').read_text(encoding='utf-8')
        self.assertIn('Este médico utilizará el sistema', formulario)
        self.assertIn('name="usa_sistema"', formulario)

    def test_centro_puede_tener_mas_medicos_que_licencias(self):
        def fake_query(sql, params=None, fetch='one'):
            if 'plan, tipo_empresa' in sql:
                return {'plan': 'empresarial', 'tipo_empresa': 'centro_salud'}
            if 'FROM empresas' in sql:
                return {'licencias_totales': 3}
            if 'FROM medicos' in sql:
                return {'total': 14}
            if 'FROM usuarios' in sql:
                return {'total': 3}
            return None

        with patch.object(subscriptions, 'execute_query', side_effect=fake_query), \
                patch.object(subscriptions, 'execute_update', return_value=1):
            ok, usados, cupo, mensaje = subscriptions.check_medico_catalog_limit(1)
            ocupadas = subscriptions.licencias_ocupadas(1)
        self.assertTrue(ok)
        self.assertEqual((usados, cupo, ocupadas), (3, 3, 3))
        self.assertIn('sin límite', mensaje)

    def test_consultorio_sigue_limitando_medicos_por_licencia(self):
        def fake_query(sql, params=None, fetch='one'):
            if 'plan, tipo_empresa' in sql:
                return {'plan': 'profesional', 'tipo_empresa': 'medico'}
            if 'FROM empresas' in sql:
                return {'licencias_totales': 3}
            if 'FROM medicos' in sql:
                return {'total': 3}
            if 'FROM usuarios' in sql:
                return {'total': 3}
            return None

        with patch.object(subscriptions, 'execute_query', side_effect=fake_query), \
                patch.object(subscriptions, 'execute_update', return_value=1):
            ok, usados, cupo, _mensaje = subscriptions.check_medico_catalog_limit(1)
        self.assertFalse(ok)
        self.assertEqual((usados, cupo), (3, 3))
