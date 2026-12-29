"""Al vencer un plan hay 7 días hábiles más de acceso."""

import unittest
from datetime import date
from unittest.mock import patch

from services import subscriptions as subscriptions_service


class GraciaPlanTests(unittest.TestCase):
    def test_plan_que_vence_hoy_sigue_con_acceso(self):
        hoy = date(2026, 12, 29)
        self.assertFalse(subscriptions_service.plan_debe_bloquearse(hoy, hoy))
        self.assertFalse(subscriptions_service.plan_en_gracia(hoy, hoy))

    def test_siete_dias_habiles_saltan_el_fin_de_semana(self):
        # Martes 29/12/2026 + 7 hábiles = jueves 07/01/2027.
        limite = subscriptions_service.fecha_limite_acceso_plan(date(2026, 12, 29))
        self.assertEqual(limite, date(2027, 1, 7))
        self.assertTrue(
            subscriptions_service.plan_en_gracia(date(2026, 12, 29), date(2026, 12, 30))
        )
        self.assertFalse(
            subscriptions_service.plan_debe_bloquearse(
                date(2026, 12, 29), date(2027, 1, 7)
            )
        )
        self.assertTrue(
            subscriptions_service.plan_debe_bloquearse(
                date(2026, 12, 29), date(2027, 1, 8)
            )
        )

    def test_viernes_cuenta_el_lunes_como_primer_dia_habil(self):
        limite = subscriptions_service.fecha_limite_acceso_plan(date(2027, 1, 8))
        self.assertEqual(limite, date(2027, 1, 19))

    def test_verificacion_no_suspende_durante_la_gracia(self):
        hoy = date(2026, 12, 30)
        empresas = [
            {'id': 1, 'fecha_fin': date(2026, 12, 29), 'estado': 'activo'},
            {'id': 2, 'fecha_fin': date(2026, 12, 1), 'estado': 'activo'},
            {'id': 3, 'fecha_fin': date(2026, 12, 29), 'estado': 'suspendido'},
        ]
        with (
            patch.object(subscriptions_service, 'inactivar_demos_vencidos'),
            patch('services.plan_upgrades.vencer_upgrades_sin_pago'),
            patch.object(subscriptions_service, '_hoy', return_value=hoy),
            patch.object(
                subscriptions_service, 'execute_query', return_value=empresas,
            ),
            patch.object(subscriptions_service, 'execute_update') as update,
        ):
            suspendidas = subscriptions_service.verificar_suscripciones_vencidas()
        self.assertEqual(suspendidas, 1)
        consultas = [llamada.args[0] for llamada in update.call_args_list]
        self.assertTrue(any("estado='suspendido'" in sql for sql in consultas))
        self.assertTrue(any("estado='activo'" in sql for sql in consultas))
        ids = [llamada.args[1][0] for llamada in update.call_args_list]
        self.assertEqual(ids, [2, 3])


if __name__ == '__main__':
    unittest.main()
