"""Estado de Facturación: el filtro de estado consulta y muestra Facturado."""

import unittest
from unittest.mock import patch

import app as app_module
import routes.patients as patients


def _usuario():
    return app_module.User(
        5, 'Admin', 'admin@example.test', 'Administrador',
        tenant_id=9, permissions={'facturacion.ver', 'facturacion.crear'},
        rbac_roles={'Administrador'}, rbac_role_count=1,
    )


class EstadoFacturacionFiltrosTests(unittest.TestCase):
    def _listar(self, query_string):
        capturado = {}

        def fake_paginated(query, params, order_by, default_per_page=25):
            capturado['query'] = query
            capturado['params'] = list(params)
            return [], {
                'page': 1, 'per_page': 50, 'total': 0, 'total_pages': 1,
                'first_item': 0, 'last_item': 0,
                'previous_url': None, 'next_url': None,
            }

        def fake_query(sql, params=None, fetch='one'):
            return []

        with app_module.app.test_request_context(
            '/facturacion/pacientes-pendientes' + query_string,
        ), patch('flask_login.utils._get_user', return_value=_usuario()), \
                patch.object(patients, 'get_current_tenant_id', return_value=9), \
                patch.object(patients, 'execute_paginated_query', side_effect=fake_paginated), \
                patch.object(patients, 'execute_query', side_effect=fake_query), \
                patch.object(patients, 'render_template', side_effect=lambda _t, **ctx: ctx):
            contexto = patients.facturacion_pacientes_pendientes()
        return capturado, contexto

    def test_por_defecto_pide_pendientes(self):
        capturado, contexto = self._listar('')
        self.assertIn('LOWER(pp.estado) = %s', capturado['query'])
        self.assertEqual(capturado['params'], [9, 'pendiente'])
        self.assertEqual(contexto['estado_filtro'], 'pendiente')

    def test_facturadas_pide_facturado(self):
        capturado, contexto = self._listar('?estado=facturado')
        self.assertEqual(capturado['params'], [9, 'facturado'])
        self.assertEqual(contexto['estado_filtro'], 'facturado')

    def test_estado_desconocido_vuelve_a_pendiente(self):
        capturado, contexto = self._listar('?estado=otro')
        self.assertEqual(capturado['params'], [9, 'pendiente'])
        self.assertEqual(contexto['estado_filtro'], 'pendiente')


if __name__ == '__main__':
    unittest.main()
