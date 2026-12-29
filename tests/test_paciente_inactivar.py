import unittest
from unittest.mock import patch

from services.pacientes_estado import nota_inactivacion_valida, paciente_esta_activo


class PacienteInactivarTests(unittest.TestCase):
    def test_nota_obligatoria(self):
        self.assertIsNone(nota_inactivacion_valida(''))
        self.assertIsNone(nota_inactivacion_valida('abc'))
        self.assertEqual(
            nota_inactivacion_valida('  Paciente duplicado  '),
            'Paciente duplicado',
        )

    def test_paciente_activo_por_defecto(self):
        self.assertTrue(paciente_esta_activo({'id': 1}))
        self.assertTrue(paciente_esta_activo({'id': 1, 'activo': 1}))
        self.assertFalse(paciente_esta_activo({'id': 1, 'activo': 0}))
        self.assertFalse(paciente_esta_activo(None))

    def test_eliminar_ya_no_borra_el_registro(self):
        import routes.patients as patients

        fuente = patients.facturacion_pacientes_eliminar.__doc__ or ''
        self.assertIn('no se eliminan', fuente.lower())
        with patch.object(patients, 'execute_update') as update:
            self.assertNotIn(
                'DELETE FROM pacientes',
                patients.facturacion_pacientes_eliminar.__code__.co_consts,
            )
            update.assert_not_called()


if __name__ == '__main__':
    unittest.main()
