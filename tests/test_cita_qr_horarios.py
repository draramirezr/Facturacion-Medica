"""Horarios por día en los carteles QR de citas."""

import unittest
from datetime import date
from unittest.mock import MagicMock

from routes.cita_qr import (
    horario_del_dia,
    horarios_del_enlace,
    leer_horarios_formulario,
    resumen_horarios,
)


class FormularioHorarios(dict):
    def getlist(self, clave):
        valor = self.get(clave, [])
        if isinstance(valor, list):
            return valor
        return [valor]


class CitaQrHorariosTests(unittest.TestCase):
    def test_cartel_viejo_repite_el_mismo_horario(self):
        enlace = {
            'hora_inicio': '08:00:00',
            'hora_fin': '18:00:00',
            'dias_semana': '1,2,3,4,5,6',
        }
        horarios = horarios_del_enlace(enlace)
        self.assertEqual(set(horarios), {1, 2, 3, 4, 5, 6})
        self.assertEqual(horarios[6], {'inicio': '08:00', 'fin': '18:00'})
        self.assertIsNone(horario_del_dia(enlace, date(2026, 12, 27)))

    def test_cada_dia_puede_tener_horario_distinto(self):
        enlace = {
            'hora_inicio': '08:00:00',
            'hora_fin': '18:00:00',
            'dias_semana': '1,6',
            'horarios_json': (
                '{"1":{"inicio":"08:00","fin":"18:00"},'
                '"6":{"inicio":"08:00","fin":"12:00"}}'
            ),
        }
        self.assertEqual(
            horario_del_dia(enlace, date(2026, 12, 28)),
            {'inicio': '08:00', 'fin': '18:00'},
        )
        self.assertEqual(
            horario_del_dia(enlace, date(2027, 1, 2)),
            {'inicio': '08:00', 'fin': '12:00'},
        )
        self.assertIsNone(horario_del_dia(enlace, date(2026, 12, 29)))
        self.assertIn('Sábado 08:00–12:00', resumen_horarios(enlace))

    def test_formulario_exige_horario_valido_por_dia(self):
        formulario = FormularioHorarios({
            'dias': ['1', '6'],
            'hora_inicio_1': '08:00',
            'hora_fin_1': '17:00',
            'hora_inicio_6': '09:00',
            'hora_fin_6': '13:00',
        })
        horarios, error = leer_horarios_formulario(formulario)
        self.assertIsNone(error)
        self.assertEqual(horarios[1]['fin'], '17:00')
        self.assertEqual(horarios[6]['inicio'], '09:00')

        formulario['hora_fin_6'] = '08:00'
        horarios, error = leer_horarios_formulario(formulario)
        self.assertIsNone(horarios)
        self.assertIn('Sábado', error)

        vacio = FormularioHorarios({'dias': []})
        horarios, error = leer_horarios_formulario(vacio)
        self.assertIsNone(horarios)
        self.assertIn('al menos un día', error)

    def test_formulario_ignora_dias_sin_marcar(self):
        formulario = MagicMock()
        formulario.getlist.return_value = ['2']
        formulario.get.side_effect = lambda clave, default=None: {
            'hora_inicio_2': '10:00',
            'hora_fin_2': '14:00',
            'hora_inicio_1': '08:00',
            'hora_fin_1': '18:00',
        }.get(clave, default)
        horarios, error = leer_horarios_formulario(formulario)
        self.assertIsNone(error)
        self.assertEqual(list(horarios), [2])


if __name__ == '__main__':
    unittest.main()
