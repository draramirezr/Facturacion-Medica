import unittest
from unittest.mock import patch

from services.catalogos_ars import ARS_PREDETERMINADAS, sembrar_ars_tenant


class CatalogosArsTests(unittest.TestCase):
    def test_catalogo_incluye_ars_nacionales(self):
        codigos = {codigo for codigo, _nombre, _rnc in ARS_PREDETERMINADAS}
        self.assertIn('SENASA', codigos)
        self.assertIn('HUMANO', codigos)
        self.assertIn('UNIVERSAL', codigos)
        self.assertGreaterEqual(len(ARS_PREDETERMINADAS), 10)
        for _codigo, _nombre, rnc in ARS_PREDETERMINADAS:
            self.assertRegex(rnc, r'^\d{9}$')
            self.assertNotEqual(rnc, '000000000')

    def test_no_siembra_sin_empresa(self):
        self.assertEqual(sembrar_ars_tenant(None), 0)
        self.assertEqual(sembrar_ars_tenant(0), 0)

    def test_inserta_solo_ars_faltantes(self):
        existentes = [
            {'codigo': 'SENASA', 'rnc': '401516454'},
            {'codigo': 'HUMANO', 'rnc': '101864427'},
        ]
        with (
            patch(
                'services.catalogos_ars.execute_query',
                return_value=existentes,
            ),
            patch('services.catalogos_ars.execute_update') as update,
        ):
            creadas = sembrar_ars_tenant(22)
        self.assertEqual(
            creadas, len(ARS_PREDETERMINADAS) - len(existentes)
        )
        self.assertEqual(update.call_count, creadas)
        primer_insert = update.call_args_list[0].args
        self.assertIn('INSERT INTO ars', primer_insert[0])
        self.assertIn('rnc', primer_insert[0])
        self.assertEqual(primer_insert[1][0], 22)
        self.assertRegex(primer_insert[1][3], r'^\d{9}$')

    def test_completa_rnc_vacio_del_catalogo(self):
        existentes = [
            {'codigo': codigo, 'rnc': None}
            for codigo, _nombre, _rnc in ARS_PREDETERMINADAS
        ]
        with (
            patch(
                'services.catalogos_ars.execute_query',
                return_value=existentes,
            ),
            patch('services.catalogos_ars.execute_update') as update,
        ):
            creadas = sembrar_ars_tenant(22)
        self.assertEqual(creadas, 0)
        self.assertEqual(update.call_count, len(ARS_PREDETERMINADAS))
        self.assertIn('UPDATE ars', update.call_args_list[0].args[0])
