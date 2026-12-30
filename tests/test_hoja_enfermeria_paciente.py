"""Al elegir un paciente, la hoja de enfermería copia sus datos básicos."""

import unittest
from pathlib import Path

import app as app_module


ROOT = Path(__file__).resolve().parents[1]


class HojaEnfermeriaPacienteTests(unittest.TestCase):
    def test_buscador_no_escribe_none_en_datos_vacios(self):
        paciente = {
            'id': 2,
            'nombre': 'FRANCIS2',
            'cedula': None,
            'nss': '4654564655',
            'telefono': None,
            'fecha_nacimiento': None,
            'sexo': None,
            'direccion': None,
            'ars_id': 12,
            'ars_nombre': 'PRUEBA',
            'nombre_pariente': None,
            'telefono_pariente': None,
        }
        with app_module.app.test_request_context('/facturacion/hojas-enfermeria/nueva'):
            html = app_module.app.jinja_env.get_template('_patient_search.html').module.patient_search(
                [paciente], 2, True, 'enfermeria_paciente'
            )
        self.assertIn('data-ars-nombre="PRUEBA"', html)
        self.assertIn('data-ars-id="12"', html)
        self.assertIn('data-nss="4654564655"', html)
        self.assertIn('data-direccion=""', html)
        self.assertIn('data-sexo=""', html)
        self.assertIn('data-fecha-nacimiento=""', html)
        self.assertNotIn('None', html)

    def test_formulario_completa_solo_datos_existentes(self):
        fuente = (
            ROOT / 'templates/facturacion/hoja_enfermeria_form.html'
        ).read_text(encoding='utf-8')
        self.assertIn('function textoPaciente(', fuente)
        self.assertIn('function edadPaciente(', fuente)
        self.assertIn('completarDesdeExpediente()', fuente)
        self.assertIn("search.dataset.endpoint}?id=", fuente)
        self.assertIn("document.getElementById('direccion').value = textoPaciente(patient.dataset.direccion)", fuente)
        self.assertIn('aplicarArs(patient.dataset.arsId, patient.dataset.arsNombre)', fuente)

    def test_suministros_empiezan_por_cantidad_sin_fecha_ni_hora(self):
        fuente = (
            ROOT / 'templates/facturacion/hoja_enfermeria_form.html'
        ).read_text(encoding='utf-8')
        self.assertNotIn('fecha_linea[]', fuente)
        self.assertNotIn('hora_linea[]', fuente)
        self.assertLess(fuente.find('name="cantidad[]"'), fuente.find('name="detalle[]"'))
        self.assertIn('<th>Cantidad</th><th>Detalle</th>', fuente)


if __name__ == '__main__':
    unittest.main()
