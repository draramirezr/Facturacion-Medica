"""Facturas de pacientes: búsqueda por rango de fechas."""

import unittest
from datetime import date
from unittest.mock import patch

import app as app_module
import routes.patient_invoices as invoices
from routes.patient_invoices import filtros_listado_facturas_pacientes


class FiltrosFechaTests(unittest.TestCase):
    def test_lee_rango_y_texto(self):
        buscar, desde, hasta = filtros_listado_facturas_pacientes({
            'buscar': 'Ana',
            'desde': '2026-12-01',
            'hasta': '2026-12-15',
        })
        self.assertEqual(buscar, 'Ana')
        self.assertEqual(desde, date(2026, 12, 1))
        self.assertEqual(hasta, date(2026, 12, 15))

    def test_ordena_rango_invertido(self):
        _, desde, hasta = filtros_listado_facturas_pacientes({
            'desde': '2026-12-20',
            'hasta': '2026-12-02',
        })
        self.assertEqual(desde, date(2026, 12, 2))
        self.assertEqual(hasta, date(2026, 12, 20))

    def test_fecha_invalida_se_ignora(self):
        _, desde, hasta = filtros_listado_facturas_pacientes({
            'desde': 'ayer',
            'hasta': '2026-13-40',
        })
        self.assertIsNone(desde)
        self.assertIsNone(hasta)

    def test_listado_aplica_el_rango_en_la_consulta(self):
        usuario = app_module.User(
            5, 'Admin', 'admin@example.test', 'Administrador',
            tenant_id=9, permissions={'facturacion.ver'},
            rbac_roles={'Administrador'}, rbac_role_count=1,
        )
        capturado = {}

        def fake_paginated(query, params, order_by):
            capturado['query'] = query
            capturado['params'] = list(params)
            return [], {
                'page': 1, 'per_page': 25, 'total': 0, 'total_pages': 1,
                'first_item': 0, 'last_item': 0,
                'previous_url': None, 'next_url': None,
            }

        with app_module.app.test_request_context(
            '/facturacion/pacientes/facturas?desde=2026-12-01&hasta=2026-12-10&buscar=Ana',
        ), patch('flask_login.utils._get_user', return_value=usuario), \
                patch.object(invoices, 'get_current_tenant_id', return_value=9), \
                patch.object(invoices, 'execute_paginated_query', side_effect=fake_paginated), \
                patch.object(invoices, 'execute_query', return_value={'n': 0, 'total': 0}), \
                patch.object(invoices, 'render_template', side_effect=lambda _t, **ctx: ctx):
            contexto = invoices.facturas_pacientes()

        self.assertIn('fecha_emision >= %s', capturado['query'])
        self.assertIn('fecha_emision <= %s', capturado['query'])
        self.assertEqual(capturado['params'][0], 9)
        self.assertEqual(capturado['params'][-2:], [date(2026, 12, 1), date(2026, 12, 10)])
        self.assertEqual(contexto['desde'], '2026-12-01')
        self.assertEqual(contexto['hasta'], '2026-12-10')
        self.assertEqual(contexto['buscar'], 'Ana')


if __name__ == '__main__':
    unittest.main()
