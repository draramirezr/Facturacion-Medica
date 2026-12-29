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
            'ZEPTOMAIL_API_KEY': os.environ.get('ZEPTOMAIL_API_KEY'),
            'ZOHO_SMTP_PASSWORD': os.environ.get('ZOHO_SMTP_PASSWORD'),
            'ZOHO_FROM_EMAIL': os.environ.get('ZOHO_FROM_EMAIL'),
            'PLATFORM_MAIL_MODE': os.environ.get('PLATFORM_MAIL_MODE'),
            'FLASK_ENV': os.environ.get('FLASK_ENV'),
            'RAILWAY_ENVIRONMENT': os.environ.get('RAILWAY_ENVIRONMENT'),
            'RAILWAY_PROJECT_ID': os.environ.get('RAILWAY_PROJECT_ID'),
        }
        os.environ['ZOHO_FROM_EMAIL'] = 'noreply@clinicrd.com'
        os.environ['PLATFORM_MAIL_MODE'] = ''
        os.environ['FLASK_ENV'] = 'development'
        os.environ.pop('RAILWAY_ENVIRONMENT', None)
        os.environ.pop('RAILWAY_PROJECT_ID', None)
        os.environ['ZEPTOMAIL_API_KEY'] = ''
        os.environ['ZOHO_SMTP_PASSWORD'] = ''

    def tearDown(self):
        for clave, valor in self._env.items():
            if valor is None:
                os.environ.pop(clave, None)
            else:
                os.environ[clave] = valor

    def test_configurado_con_resend_aunque_no_haya_smtp(self):
        os.environ['RESEND_API_KEY'] = 're_prueba'
        self.assertTrue(plataforma_correo_configurado())

    def test_resend_es_el_envio_principal(self):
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

    def test_si_resend_falla_usa_zeptomail(self):
        os.environ['RESEND_API_KEY'] = 're_prueba'
        os.environ['ZEPTOMAIL_API_KEY'] = 'zepto-prueba'
        fallo = Mock()
        fallo.status_code = 429
        fallo.text = '{"message":"daily quota"}'
        fallo.json.return_value = {'message': 'daily quota'}
        ok_zepto = Mock()
        ok_zepto.status_code = 201
        ok_zepto.text = '{}'
        with patch(
            'services.platform_mail.requests.post',
            side_effect=[fallo, ok_zepto],
        ) as post:
            ok, detalle = enviar_correo_plataforma(
                'dra@example.com', 'Asunto', '<p>Hola</p>',
            )
        self.assertTrue(ok)
        self.assertEqual(detalle, 'Correo enviado')
        self.assertEqual(post.call_count, 2)
        self.assertEqual(
            post.call_args_list[1].args[0],
            'https://cpaas.zoho.com/v1.1/email',
        )

    def test_modo_resend_no_cae_a_zeptomail(self):
        os.environ['RESEND_API_KEY'] = 're_prueba'
        os.environ['ZEPTOMAIL_API_KEY'] = 'zepto-prueba'
        os.environ['PLATFORM_MAIL_MODE'] = 'resend'
        fallo = Mock()
        fallo.status_code = 403
        fallo.text = '{"message":"invalid"}'
        fallo.json.return_value = {'message': 'invalid'}
        with patch('services.platform_mail.requests.post', return_value=fallo) as post:
            ok, detalle = enviar_correo_plataforma(
                'dra@example.com', 'Asunto', '<p>Hola</p>',
            )
        self.assertFalse(ok)
        self.assertIn('Resend', detalle)
        post.assert_called_once()
