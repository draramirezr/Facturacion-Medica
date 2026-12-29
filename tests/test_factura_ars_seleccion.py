"""Selección de pendientes para factura ARS: misma ARS y estado pendiente."""

import unittest
from unittest.mock import patch

import app as app_module
import routes.patients as patients
from services.factura_ars_seleccion import (
    ids_desde_valores,
    seleccion_pendientes_para_factura,
)


def _usuario(permisos):
    return app_module.User(
        5, 'Admin', 'admin@example.test', 'Administrador',
        tenant_id=9, permissions=permisos,
        rbac_roles={'Administrador'}, rbac_role_count=1,
    )


class SeleccionFacturaArsTests(unittest.TestCase):
    def test_ids_unicos_y_validos(self):
        self.assertEqual(ids_desde_valores(['3', '3,8', 'x', '0']), [3, 8])

    def test_acepta_pendientes_de_la_misma_ars(self):
        filas = [
            {'id': 4, 'ars_id': 2, 'estado': 'Pendiente'},
            {'id': 7, 'ars_id': 2, 'estado': 'Pendiente'},
        ]
        with patch('services.factura_ars_seleccion.execute_query', return_value=filas):
            seleccion, error = seleccion_pendientes_para_factura(9, ['4', '7'])
        self.assertIsNone(error)
        self.assertEqual(seleccion, {'ars_id': 2, 'ids': [4, 7]})

    def test_rechaza_ars_distintas(self):
        filas = [
            {'id': 4, 'ars_id': 2, 'estado': 'Pendiente'},
            {'id': 7, 'ars_id': 5, 'estado': 'Pendiente'},
        ]
        with patch('services.factura_ars_seleccion.execute_query', return_value=filas):
            seleccion, error = seleccion_pendientes_para_factura(9, ['4', '7'])
        self.assertIsNone(seleccion)
        self.assertIn('una sola ARS', error)

    def test_rechaza_facturado(self):
        filas = [{'id': 4, 'ars_id': 2, 'estado': 'Facturado'}]
        with patch('services.factura_ars_seleccion.execute_query', return_value=filas):
            seleccion, error = seleccion_pendientes_para_factura(9, ['4'])
        self.assertIsNone(seleccion)
        self.assertIn('pendientes', error)

    def test_ruta_redirige_a_nueva_factura(self):
        usuario = _usuario({'facturacion.crear', 'facturacion.ver'})
        with app_module.app.test_request_context(
            '/facturacion/pacientes-pendientes/facturar',
            method='POST',
            data={'pendiente_ids': ['4', '7']},
        ), patch('flask_login.utils._get_user', return_value=usuario), \
                patch.object(patients, 'get_current_tenant_id', return_value=9), \
                patch(
                    'services.factura_ars_seleccion.seleccion_pendientes_para_factura',
                    return_value=({'ars_id': 2, 'ids': [4, 7]}, None),
                ):
            respuesta = patients.facturacion_pacientes_pendientes_facturar()
        self.assertEqual(respuesta.status_code, 302)
        self.assertIn('/facturacion/generar', respuesta.location)
        self.assertIn('ars_id=2', respuesta.location)
        self.assertIn('pacientes_ids=4,7', respuesta.location)


if __name__ == '__main__':
    unittest.main()
