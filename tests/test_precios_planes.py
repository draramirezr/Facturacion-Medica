"""Los precios de planes en pesos se redondean al peso."""

import unittest
from decimal import Decimal

from services.tipo_cambio import catalogo_precios, formato_dop, monto_dop


TASA = {'compra': Decimal('61.03'), 'fecha': '29/12/2026'}


class PreciosPlanesRedondeadosTests(unittest.TestCase):
    def test_redondea_al_peso(self):
        self.assertEqual(monto_dop(Decimal('20'), TASA), Decimal('1221'))
        self.assertEqual(monto_dop(Decimal('30'), TASA), Decimal('1831'))
        self.assertEqual(monto_dop(Decimal('60'), TASA), Decimal('3662'))

    def test_formato_sin_centavos(self):
        self.assertEqual(formato_dop(Decimal('1220.60')), 'RD$ 1,221')
        self.assertEqual(formato_dop(Decimal('1830.89')), 'RD$ 1,831')
        self.assertEqual(formato_dop(Decimal('3661.79')), 'RD$ 3,662')

    def test_catalogo_muestra_pesos_redondeados(self):
        precios = catalogo_precios(TASA)
        self.assertEqual(precios['planes']['basico']['mensual_dop'], 'RD$ 1,221')
        self.assertEqual(precios['planes']['profesional']['mensual_dop'], 'RD$ 1,831')
        self.assertEqual(precios['planes']['empresarial']['mensual_dop'], 'RD$ 3,662')
        self.assertNotIn('.', precios['planes']['basico']['mensual_dop'])
        self.assertNotIn('.', precios['usuario_dop'])


if __name__ == '__main__':
    unittest.main()
