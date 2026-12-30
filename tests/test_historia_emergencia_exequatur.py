"""La historia de emergencia muestra el exequátur junto a la firma."""

import unittest
from unittest.mock import patch

import app as app_module
import routes.emergency as emergency


HISTORIA = {
    'id': 8,
    'fecha': '2026-12-29',
    'hora_servicio': '20:00',
    'autorizacion': None,
    'nombre_paciente': 'Paciente Demo',
    'edad': 30,
    'sexo': 'F',
    'ars_nombre': None,
    'numero_afiliado': None,
    'nss': None,
    'motivo_emergencia': 'Dolor',
    'historia_enfermedad': 'Inicio súbito',
    'datos_clinicos': '{}',
    'diagnostico_impresion': 'Observación',
    'estatus_paciente': 'Estable',
    'origen_enfermedad': 'Común',
    'observaciones': None,
    'medico_nombre': 'Dr. Carlos Peña',
    'medico_exequatur': '445566',
    'datos': {},
}


class HistoriaEmergenciaExequaturTests(unittest.TestCase):
    def test_consulta_trae_exequatur_del_medico(self):
        with patch.object(emergency, 'execute_query', return_value=dict(HISTORIA)) as consulta:
            historia = emergency.obtener_historia_emergencia(8, 3)
        sql = consulta.call_args.args[0]
        self.assertIn('m.exequatur AS medico_exequatur', sql)
        self.assertIn('LEFT JOIN medicos m', sql)
        self.assertEqual(historia['medico_exequatur'], '445566')

    def test_firma_muestra_exequatur(self):
        with app_module.app.test_request_context('/facturacion/historias-emergencia/8'), \
                patch.object(emergency, 'get_current_tenant_id', return_value=3), \
                patch.object(emergency, 'obtener_historia_emergencia', return_value=dict(HISTORIA)), \
                patch.object(emergency, 'detalle_consumo_historia', return_value=[]), \
                patch.object(emergency, 'historia_editable_por_usuario', return_value=False):
            handler = emergency.facturacion_historia_emergencia_ver
            while hasattr(handler, '__wrapped__'):
                handler = handler.__wrapped__
            html = handler(8)
        firma = html.split('history-signature', 1)[1]
        self.assertIn('Dr. Carlos Peña', firma)
        self.assertIn('Firma del médico', firma)
        self.assertIn('Exequátur 445566', firma)
        self.assertLess(firma.find('Firma del médico'), firma.find('Exequátur 445566'))


if __name__ == '__main__':
    unittest.main()
