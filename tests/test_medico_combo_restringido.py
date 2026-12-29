"""Si el usuario es médico, el combo de médico solo lo muestra a él."""

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import app as app_module
import routes.nursing as nursing


ROOT = Path(__file__).resolve().parents[1]


class MedicoComboRestringidoTests(unittest.TestCase):
    def test_medico_vinculado_queda_restringido(self):
        usuario = SimpleNamespace(
            perfil='Registro de Facturas',
            rbac_roles=('Médico',),
            medico_id=10,
        )
        with patch.object(nursing, 'current_user', usuario):
            self.assertEqual(nursing.medico_id_enfermeria_restringido(), 10)

    def test_administrador_sigue_viendo_todos(self):
        usuario = SimpleNamespace(
            perfil='Administrador',
            rbac_roles=('Administrador',),
            medico_id=10,
        )
        with patch.object(nursing, 'current_user', usuario):
            self.assertIsNone(nursing.medico_id_enfermeria_restringido())

    def test_hoja_enfermeria_autocompleta_al_medico(self):
        fuente = (
            ROOT / 'templates/facturacion/hoja_enfermeria_form.html'
        ).read_text(encoding='utf-8')
        self.assertIn('enfermeria_restringida and medicos', fuente)
        self.assertIn('name="medico_id"', fuente)
        self.assertIn('readonly', fuente)

    def test_evolucion_autocompleta_al_medico(self):
        fuente = (
            ROOT / 'templates/facturacion/historia_clinica_ver.html'
        ).read_text(encoding='utf-8')
        self.assertIn('historias_restringidas and medicos', fuente)
        self.assertIn('name="medico_evolucion"', fuente)
        self.assertIn('readonly', fuente)


if __name__ == '__main__':
    unittest.main()
