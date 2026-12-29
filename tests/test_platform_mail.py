import os
import unittest
from unittest.mock import Mock, patch

from services.platform_mail import (
    enviar_correo_plataforma,
    plataforma_correo_configurado,
)


class PlatformMailTests(unittest.TestCase):
    def setUp(self):
        self._env = {
            'RESEND_API_KEY': os.environ.get('RESEND_API_KEY'),
            'ZOHO_FROM_EMAIL': os.environ.get('ZOHO_FROM_EMAIL'),
            'ZOHO_FROM_NAME': os.environ.get('ZOHO_FROM_NAME'),
        }
        os.environ['ZOHO_FROM_EMAIL'] = 'noreply@clinicrd.com'
        os.environ['ZOHO_FROM_NAME'] = 'ClinicRD'
        os.environ['RESEND_API_KEY'] = ''

    def tearDown(self):
        for clave, valor in self._env.items():
            if valor is None:
                os.environ.pop(clave, None)
            else:
                os.environ[clave] = valor

    def test_no_configurado_sin_resend(self):
        self.assertFalse(plataforma_correo_configurado())

    def test_configurado_con_resend(self):
        os.environ['RESEND_API_KEY'] = 're_prueba'
        self.assertTrue(plataforma_correo_configurado())

    def test_sin_clave_no_intenta_otro_proveedor(self):
        with patch('services.platform_mail.requests.post') as post:
            ok, detalle = enviar_correo_plataforma(
                'dra@example.com', 'Asunto', '<p>Hola</p>',
            )
        self.assertFalse(ok)
        self.assertIn('RESEND_API_KEY', detalle)
        post.assert_not_called()

    def test_resend_es_el_unico_envio(self):
        os.environ['RESEND_API_KEY'] = 're_prueba'
        respuesta = Mock()
        respuesta.status_code = 200
        respuesta.text = '{"id":"abc"}'
        with patch('services.platform_mail.requests.post', return_value=respuesta) as post:
            ok, detalle = enviar_correo_plataforma(
                'dra@example.com',
                'Activar cuenta',
                '<p>Hola</p>',
                texto='Hola',
            )
        self.assertTrue(ok)
        self.assertEqual(detalle, 'Correo enviado')
        post.assert_called_once()
        args, kwargs = post.call_args
        self.assertEqual(args[0], 'https://api.resend.com/emails')
        self.assertEqual(kwargs['headers']['Authorization'], 'Bearer re_prueba')
        self.assertEqual(kwargs['json']['from'], 'ClinicRD <noreply@clinicrd.com>')
        self.assertEqual(kwargs['json']['to'], ['dra@example.com'])
        self.assertEqual(kwargs['json']['html'], '<p>Hola</p>')

    def test_resend_incluye_adjunto_en_base64(self):
        os.environ['RESEND_API_KEY'] = 're_prueba'
        respuesta = Mock()
        respuesta.status_code = 200
        respuesta.text = '{"id":"abc"}'
        with patch('services.platform_mail.requests.post', return_value=respuesta) as post:
            ok, _detalle = enviar_correo_plataforma(
                'dra@example.com',
                'Factura',
                '<p>PDF</p>',
                adjuntos=[('factura.pdf', b'%PDF', 'application/pdf')],
            )
        self.assertTrue(ok)
        adjunto = post.call_args.kwargs['json']['attachments'][0]
        self.assertEqual(adjunto['filename'], 'factura.pdf')
        self.assertEqual(adjunto['content'], 'JVBERg==')

    def test_si_resend_falla_no_cae_a_zeptomail(self):
        os.environ['RESEND_API_KEY'] = 're_prueba'
        fallo = Mock()
        fallo.status_code = 429
        fallo.text = '{"message":"daily quota"}'
        fallo.json.return_value = {'message': 'daily quota'}
        with patch('services.platform_mail.requests.post', return_value=fallo) as post:
            ok, detalle = enviar_correo_plataforma(
                'dra@example.com', 'Asunto', '<p>Hola</p>',
            )
        self.assertFalse(ok)
        self.assertIn('Resend', detalle)
        post.assert_called_once()
        self.assertEqual(post.call_args.args[0], 'https://api.resend.com/emails')
