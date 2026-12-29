"""La edad del paciente se calcula con la fecha de nacimiento y se muestra."""

import unittest
from pathlib import Path


class PacienteEdadTests(unittest.TestCase):
    def test_formulario_muestra_edad_calculada(self):
        fuente = (
            Path(__file__).resolve().parents[1]
            / 'templates/facturacion/paciente_form.html'
        ).read_text(encoding='utf-8')
        self.assertIn('id="edad-paciente"', fuente)
        self.assertIn('function mostrarEdad()', fuente)
        self.assertIn('calcularEdad(fechaNacimiento.value)', fuente)
        self.assertIn("fechaNacimiento.addEventListener('input', actualizarPariente)", fuente)
