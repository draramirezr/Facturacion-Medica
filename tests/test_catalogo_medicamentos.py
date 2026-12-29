import unittest
from contextlib import nullcontext
from unittest.mock import patch

from services.catalogo_medicamentos import (
    catalogo_articulos_base,
    sembrar_medicamentos_tenant,
)


class CatalogoMedicamentosTests(unittest.TestCase):
    def test_catalogo_solo_producto_grupo_presentacion(self):
        articulos = catalogo_articulos_base()
        self.assertGreaterEqual(len(articulos), 200)
        claves = set()
        for item in articulos:
            self.assertEqual(set(item), {'producto', 'grupo', 'presentacion', 'tipo'})
            self.assertTrue(item['producto'])
            self.assertTrue(item['grupo'])
            self.assertTrue(item['presentacion'])
            self.assertIn(item['tipo'], {'MEDICAMENTO', 'MATERIAL'})
            self.assertNotIn('precio', item)
            clave = (item['producto'].casefold(), item['presentacion'].casefold())
            self.assertNotIn(clave, claves)
            claves.add(clave)
        productos = {item['producto'] for item in articulos}
        self.assertTrue(any(nombre.startswith('Acetaminof') for nombre in productos))
        self.assertTrue(any('Aceite de Higado de Bacalao' in nombre for nombre in productos))

    def test_no_siembra_sin_empresa_ni_otro_plan(self):
        self.assertEqual(sembrar_medicamentos_tenant(None), 0)
        self.assertEqual(sembrar_medicamentos_tenant(0), 0)
        with patch(
            'services.plan_features.tenant_plan_centro_medico',
            return_value=False,
        ), patch('services.catalogo_medicamentos.execute_update') as update:
            self.assertEqual(sembrar_medicamentos_tenant(22), 0)
        update.assert_not_called()

    def test_inserta_solo_articulos_faltantes(self):
        base = catalogo_articulos_base()
        existente = {
            'descripcion': base[0]['producto'],
            'presentacion': base[0]['presentacion'],
            'unidad': base[0]['presentacion'],
        }
        with (
            patch(
                'services.plan_features.tenant_plan_centro_medico',
                return_value=True,
            ),
            patch(
                'services.catalogo_medicamentos.execute_query',
                side_effect=[[existente], []],
            ),
            patch(
                'services.catalogo_medicamentos.database_transaction',
                return_value=nullcontext(),
            ),
            patch(
                'services.catalogo_medicamentos.execute_update',
                return_value=1,
            ) as update,
            patch(
                'services.catalogo_medicamentos._usuario_actual_id',
                return_value=None,
            ),
        ):
            creadas = sembrar_medicamentos_tenant(22)
        self.assertEqual(creadas, len(base) - 1)
        self.assertEqual(update.call_count, len(base) - 1)
        sql, params = update.call_args_list[0].args
        self.assertIn('INSERT INTO almacen_articulos', sql)
        self.assertEqual(params[0], 22)
        sembrados = [call.args[1][4] for call in update.call_args_list]
        self.assertNotIn(base[0]['producto'], sembrados)
        self.assertTrue(set(sembrados).issubset({item['producto'] for item in base}))
