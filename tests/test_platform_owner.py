import unittest
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import app as app_module
from auth.helpers import usuario_es_dueno_software
from services import platform as platform_service


class PlatformOwnerTests(unittest.TestCase):
    def test_owner_nav_exposes_platform_modules(self):
        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'base.html'
        ).read_text(encoding='utf-8')
        self.assertIn("url_for('plataforma_dashboard')", plantilla)
        self.assertIn("url_for('plataforma_alertas')", plantilla)
        self.assertIn("url_for('plataforma_facturas')", plantilla)
        self.assertIn("url_for('plataforma_reportes')", plantilla)
        self.assertIn("url_for('plataforma_demos')", plantilla)
        self.assertIn('Equipo ClinicRD', plantilla)
        self.assertLess(
            plantilla.find("url_for('plataforma_dashboard')"),
            plantilla.find("url_for('admin_empresas')"),
        )

    def test_owner_reports_show_page_views(self):
        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'admin'
            / 'plataforma'
            / 'reportes.html'
        ).read_text(encoding='utf-8')
        self.assertIn('Visitas a la página', plantilla)
        self.assertIn('visitas.hoy', plantilla)
        self.assertNotIn('visitas.por_dia', plantilla)
        self.assertIn('align-items-stretch', plantilla)
        self.assertEqual(plantilla.count('csp-s-e7b6ea38 h-100 w-100'), 4)

    def test_page_view_summary_groups_by_day(self):
        hoy = date.today()
        filas = [
            {'pagina': 'index', 'fecha': hoy, 'vistas': 5},
            {'pagina': 'registro', 'fecha': hoy, 'vistas': 2},
            {'pagina': 'index', 'fecha': hoy - timedelta(days=2), 'vistas': 3},
        ]
        with (
            patch.object(platform_service, 'execute_query', side_effect=[filas, {'total': 10}]),
        ):
            resumen = platform_service.resumen_visitas_pagina(30)
        self.assertEqual(resumen['hoy'], 7)
        self.assertEqual(resumen['inicio_hoy'], 5)
        self.assertEqual(resumen['registro_hoy'], 2)
        self.assertEqual(resumen['total'], 10)
        self.assertEqual(resumen['por_dia'][0]['total'], 7)

    def test_logged_in_user_is_not_counted_as_page_view(self):
        usuario = SimpleNamespace(is_authenticated=True)
        with (
            app_module.app.test_request_context('/'),
            patch('flask_login.utils._get_user', return_value=usuario),
            patch.object(platform_service, 'execute_update') as update,
        ):
            self.assertFalse(platform_service.registrar_vista_pagina('index'))
        update.assert_not_called()

    def test_anonymous_page_view_is_counted(self):
        usuario = SimpleNamespace(is_authenticated=False)
        with (
            app_module.app.test_request_context(
                '/', headers={'User-Agent': 'Mozilla/5.0'},
            ),
            patch('flask_login.utils._get_user', return_value=usuario),
            patch.object(platform_service, 'execute_update') as update,
        ):
            self.assertTrue(platform_service.registrar_vista_pagina('index'))
        update.assert_called_once()

    def test_public_home_does_not_show_demo_request_form(self):
        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'inicio.html'
        ).read_text(encoding='utf-8')
        self.assertNotIn("url_for('solicitar_demo')", plantilla)
        self.assertNotIn('Solicita o activa tu prueba', plantilla)
        self.assertIn("url_for('enviar_contacto')", plantilla)
        self.assertIn('soporte.telefono', plantilla)
        self.assertIn('id="contacto"', plantilla)
        self.assertIn('name="telefono"', plantilla)
        self.assertIn('data-digits-only="10"', plantilla)
        self.assertIn('application/ld+json', plantilla)
        self.assertIn('og:title', plantilla)
        self.assertIn('seo.canonical', plantilla)
        self.assertIn('Recetas, licencias y constancias', plantilla)
        self.assertIn('Almacén e inventario', plantilla)
        self.assertIn('Solo en el plan Centro médico', plantilla)
        self.assertIn('Agenda inteligente + QR para citas', plantilla)
        independiente = plantilla.split('data-plan="basico"', 1)[1].split('data-plan="profesional"', 1)[0]
        consultorio = plantilla.split('data-plan="profesional"', 1)[1].split('data-plan="empresarial"', 1)[0]
        self.assertNotIn('Agenda inteligente + QR para citas', independiente)
        self.assertIn('Agenda inteligente + QR para citas', consultorio)

    def test_public_seo_files_and_legacy_urls(self):
        import routes.public as public_routes

        with app_module.app.test_request_context('/robots.txt'):
            robots = public_routes.robots_txt()
        with app_module.app.test_request_context('/sitemap.xml'):
            mapa = public_routes.sitemap_xml()
        with app_module.app.test_request_context('/contact'):
            contacto = public_routes.redirects()

        self.assertIn('Disallow: /facturacion', robots.get_data(as_text=True))
        self.assertIn('Googlebot', robots.get_data(as_text=True))
        self.assertIn('sitemap.xml', robots.get_data(as_text=True))
        mapa_texto = mapa.get_data(as_text=True)
        self.assertIn('<loc>', mapa_texto)
        self.assertIn('/software-medico', mapa_texto)
        self.assertIn('/facturacion-electronica-ecf', mapa_texto)
        self.assertIn('/gestion-de-pacientes', mapa_texto)
        self.assertIn('/software-para-clinicas', mapa_texto)
        self.assertIn('/software-para-consultorios', mapa_texto)
        self.assertEqual(contacto.status_code, 301)
        self.assertTrue(contacto.location.endswith('/#contacto'))

        base = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'base.html'
        ).read_text(encoding='utf-8')
        self.assertNotIn('draramirez.com', base)
        self.assertIn('noindex, nofollow', base)

    def test_apex_domain_redirects_to_www(self):
        from core.security import redirect_apex_host

        with app_module.app.test_request_context(
            '/software-para-consultorios',
            headers={'Host': 'clinicrd.com'},
        ):
            respuesta = redirect_apex_host()
        self.assertEqual(respuesta.status_code, 301)
        self.assertEqual(
            respuesta.location,
            'https://www.clinicrd.com/software-para-consultorios',
        )

        with app_module.app.test_request_context(
            '/',
            headers={'Host': 'www.clinicrd.com'},
        ):
            self.assertIsNone(redirect_apex_host())

    def test_public_contact_requires_message_fields(self):
        import routes.public as public_routes

        with app_module.app.test_request_context(
            '/contacto',
            method='POST',
            data={'nombre': '', 'email': 'invalido', 'telefono': '', 'mensaje': ''},
        ):
            with patch.object(public_routes, 'flash') as avisos:
                redireccion = public_routes.enviar_contacto()
        self.assertEqual(redireccion.status_code, 302)
        self.assertTrue(redireccion.location.endswith('#contacto'))
        avisos.assert_called()

    def test_public_contact_rejects_phone_with_letters(self):
        import routes.public as public_routes

        with app_module.app.test_request_context(
            '/contacto',
            method='POST',
            data={
                'nombre': 'Matias',
                'email': 'persona@example.com',
                'telefono': '809ABC1234',
                'mensaje': 'Hola',
            },
        ):
            with patch.object(public_routes, 'flash') as avisos:
                redireccion = public_routes.enviar_contacto()
        self.assertEqual(redireccion.status_code, 302)
        self.assertTrue(redireccion.location.endswith('#contacto'))
        avisos.assert_called()
        mensaje = avisos.call_args[0][0]
        self.assertIn('teléfono', mensaje.lower())

    def test_public_contact_sends_thank_you_to_visitor(self):
        import routes.public as public_routes
        from services.email_content import correo_acuse_contacto

        asunto, texto, html_body = correo_acuse_contacto('Matias')
        self.assertIn('Gracias por contactar', asunto)
        self.assertIn('24 horas', texto)
        self.assertIn('24 horas', html_body)
        self.assertIn('829-844-6360', texto)
        self.assertIn('829-844-6360', html_body)
        self.assertIn('escribir directo al teléfono', texto)
        self.assertNotIn('Escríbanos a', html_body)
        self.assertNotIn('Necesita ayuda', html_body)

        with app_module.app.test_request_context(
            '/contacto',
            method='POST',
            data={
                'nombre': 'Matias',
                'email': 'persona@example.com',
                'telefono': '8095551234',
                'mensaje': 'Quiero informacion',
            },
        ):
            with patch.object(public_routes, 'flash') as avisos, patch(
                'services.platform_mail.plataforma_correo_configurado',
                return_value=True,
            ), patch(
                'services.platform_mail.enviar_correo_plataforma',
                return_value=(True, 'Correo enviado'),
            ) as envio_soporte, patch(
                'services.platform_mail.enviar_desde_soporte',
                return_value=(True, 'Correo enviado'),
            ) as envio_visitante:
                redireccion = public_routes.enviar_contacto()

        self.assertEqual(redireccion.status_code, 302)
        self.assertTrue(redireccion.location.endswith('#contacto'))
        envio_soporte.assert_called_once()
        self.assertEqual(envio_soporte.call_args[0][0], 'soporte@clinicrd.com')
        envio_visitante.assert_called_once()
        self.assertEqual(envio_visitante.call_args[0][0], 'persona@example.com')
        self.assertIn('Gracias por contactar', envio_visitante.call_args[0][1])
        self.assertIn('24 horas', envio_visitante.call_args.kwargs.get('texto', ''))
        avisos.assert_called()
        self.assertIn('24 horas', avisos.call_args[0][0])

    def test_public_signup_is_seven_day_demo(self):
        source = (
            Path(app_module.__file__).resolve().parent
            / 'auth'
            / 'routes.py'
        ).read_text(encoding='utf-8')
        self.assertIn('timedelta(days=7)', source)
        self.assertNotIn('timedelta(days=30)', source)

    def test_pending_payment_companies_query_groups_by_empresa(self):
        with patch.object(platform_service, 'execute_query', return_value=[
            {'id': 1, 'razon_social': 'Dra. Shirley Ramírez', 'monto_pendiente': 20, 'facturas_pendientes': 1},
        ]) as query:
            filas = platform_service.empresas_pendientes_pago()
        self.assertEqual(filas[0]['razon_social'], 'Dra. Shirley Ramírez')
        self.assertIn("f.estado='pendiente'", query.call_args.args[0])
        self.assertIn('GROUP BY', query.call_args.args[0])

    def test_resumen_separates_paid_and_pending(self):
        filas = [
            {'monto': 40, 'estado': 'pagada'},
            {'monto': 20, 'estado': 'pendiente'},
            {'monto': 100, 'estado': 'anulada'},
        ]
        with patch.object(platform_service, 'listar_facturas_plataforma', return_value=filas):
            _facturas, resumen = platform_service.resumen_facturacion_plataforma()
        self.assertEqual(resumen['pagada'], 40)
        self.assertEqual(resumen['pendiente'], 20)
        self.assertEqual(resumen['anulada'], 100)
        self.assertEqual(resumen['cantidad_pagada'], 1)

    def test_owner_can_enable_seven_day_demo(self):
        hoy = date.today()
        with (
            patch.object(platform_service, 'execute_query', return_value={'id': 9}),
            patch.object(platform_service, 'execute_update') as update,
        ):
            self.assertTrue(platform_service.habilitar_demo_empresa(9))
        self.assertEqual(update.call_args.args[1][1], hoy + timedelta(days=7))

    def test_expired_demo_is_inactivated(self):
        from services import subscriptions as subscriptions_service
        with (
            patch.object(
                subscriptions_service, 'execute_query',
                return_value={'total': 2},
            ),
            patch.object(subscriptions_service, 'execute_update') as update,
        ):
            self.assertEqual(subscriptions_service.inactivar_demos_vencidos(), 2)
        self.assertIn("estado='inactivo'", update.call_args.args[0])
        self.assertIn('es_demo=1', update.call_args.args[0])

    def test_owner_can_upgrade_demo_to_paid_client(self):
        hoy = date.today()
        with (
            patch.object(
                platform_service, 'execute_query',
                return_value={'id': 9, 'licencias_totales': 2},
            ),
            patch.object(platform_service, 'execute_update'),
            patch.object(platform_service, 'crear_factura_plataforma', return_value=44) as factura,
        ):
            resultado = platform_service.dar_de_alta_empresa(9, plan='profesional', meses=1)
        self.assertEqual(resultado['plan'], 'profesional')
        self.assertEqual(resultado['fecha_fin'], hoy + timedelta(days=30))
        self.assertEqual(resultado['factura_id'], 44)
        factura.assert_called_once()

    def test_platform_invoice_pdf_contains_number(self):
        factura = {
            'id': 1,
            'numero': 'FP-2026-0001',
            'fecha': date.today(),
            'empresa_nombre': 'Dra. Shirley Ramírez',
            'empresa_email': 'cliente@example.com',
            'empresa_telefono': '8090000000',
            'plan': 'basico',
            'licencias': 1,
            'periodo_inicio': date.today(),
            'periodo_fin': date.today(),
            'estado': 'pendiente',
            'notas': '',
            'monto': 20,
        }
        pdf = platform_service.generar_pdf_factura_plataforma(factura)
        contenido = pdf.getvalue()
        self.assertTrue(contenido.startswith(b'%PDF'))
        self.assertGreater(len(contenido), 200)

    def test_email_requires_company_address(self):
        ok, detalle = platform_service.enviar_factura_plataforma_por_correo(
            {'numero': 'FP-2026-0001', 'empresa_email': ''},
        )
        self.assertFalse(ok)
        self.assertIn('correo', detalle.lower())

    def test_tenant_admin_is_not_owner(self):
        admin = SimpleNamespace(tenant_id=1, perfil='Administrador')
        owner = SimpleNamespace(tenant_id=None, perfil='Administrador')
        self.assertFalse(usuario_es_dueno_software(admin))
        self.assertTrue(usuario_es_dueno_software(owner))

    def test_tenant_admin_cannot_change_subscription_fields(self):
        import routes.admin_companies as companies

        admin = app_module.User(
            4, 'Admin', 'admin@facturacion.com', 'Administrador', tenant_id=5,
        )
        empresa = {
            'id': 5,
            'nombre': 'Clinica',
            'razon_social': 'Clinica SRL',
            'rnc': '00100000009',
            'telefono': '8095550101',
            'email': 'clinica@example.com',
            'direccion': 'Santo Domingo',
            'fecha_inicio': date(2026, 9, 20),
            'fecha_fin': date(2026, 11, 30),
            'licencias_totales': 10,
            'plan': 'profesional',
            'estado': 'activo',
            'tipo_empresa': 'medico',
        }
        captured = {}

        def fake_update(query, params=None):
            captured['params'] = params

        with app_module.app.test_request_context(
            '/admin/empresas/5/editar',
            method='POST',
            data={
                'nombre': 'Clinica',
                'razon_social': 'Clinica SRL',
                'rnc': '00100000009',
                'telefono': '8095550101',
                'email': 'clinica@example.com',
                'direccion': 'Santo Domingo',
                'tipo_empresa': 'medico',
                'fecha_inicio': '2020-01-01',
                'fecha_fin': '2099-12-31',
                'licencias_totales': '999',
                'plan': 'empresarial',
                'estado': 'inactivo',
            },
        ):
            with (
                patch.object(companies, 'current_user', admin),
                patch.object(companies, 'get_current_tenant_id', return_value=5),
                patch.object(companies, 'execute_query', return_value=empresa),
                patch.object(companies, 'execute_update', side_effect=fake_update),
                patch.object(companies, 'flash'),
                patch(
                    'services.identificadores.error_rnc_en_otra_empresa',
                    return_value=None,
                ),
                patch(
                    'services.company_email_change.asegurar_columnas_cambio_correo',
                ),
                patch(
                    'services.company_email_change.execute_update',
                ),
            ):
                companies.admin_empresas_editar.__wrapped__(5)

        self.assertEqual(captured['params'][6], '2026-09-20')
        self.assertEqual(captured['params'][7], '2026-11-30')
        self.assertEqual(captured['params'][8], 10)
        self.assertEqual(captured['params'][9], 'profesional')
        self.assertEqual(captured['params'][10], 'activo')

        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'admin'
            / 'empresas'
            / 'form.html'
        ).read_text(encoding='utf-8')
        self.assertIn('puede_editar_suscripcion', plantilla)
        self.assertIn('Solo el dueño de ClinicRD', plantilla)
        self.assertLess(
            plantilla.find('Actualizar Empresa'),
            plantilla.find('Mejorar mi plan'),
        )

    def test_owner_can_renew_dates_without_rnc_or_address(self):
        import routes.admin_companies as companies

        owner = app_module.User(
            31, 'Dueño', 'dueno@clinicrd.com', 'Administrador', tenant_id=None,
        )
        empresa = {
            'id': 3,
            'nombre': 'CAIDSLASCHARCAS',
            'razon_social': 'CAIDSLASCHARCAS',
            'rnc': None,
            'telefono': '8093592572',
            'email': 'dra.winnieramirez@gmail.com',
            'direccion': None,
            'fecha_inicio': date(2026, 11, 25),
            'fecha_fin': date(2026, 12, 25),
            'licencias_totales': 5,
            'plan': 'empresarial',
            'estado': 'suspendido',
            'tipo_empresa': 'centro_salud',
        }
        captured = {}

        def fake_update(query, params=None):
            captured['params'] = params

        with app_module.app.test_request_context(
            '/admin/empresas/editar/3',
            method='POST',
            data={
                'nombre': 'CAIDSLASCHARCAS',
                'razon_social': 'CAIDSLASCHARCAS',
                'rnc': 'None',
                'telefono': '8093592572',
                'email': 'dra.winnieramirez@gmail.com',
                'direccion': 'None',
                'tipo_empresa': 'centro_salud',
                'fecha_inicio': '2026-11-25',
                'fecha_fin': '2027-01-25',
                'licencias_totales': '5',
                'plan': 'empresarial',
                'estado': 'activo',
            },
        ):
            with (
                patch.object(companies, 'current_user', owner),
                patch.object(companies, 'get_current_tenant_id', return_value=None),
                patch.object(companies, 'execute_query', return_value=empresa),
                patch.object(companies, 'execute_update', side_effect=fake_update),
                patch.object(companies, 'flash'),
                patch(
                    'services.identificadores.error_rnc_en_otra_empresa',
                    return_value=None,
                ),
                patch(
                    'services.company_email_change.asegurar_columnas_cambio_correo',
                ),
                patch(
                    'services.company_email_change.solicitar_cambio_correo_empresa',
                    return_value=('igual', None),
                ),
            ):
                companies.admin_empresas_editar.__wrapped__(3)

        self.assertEqual(captured['params'][6], '2026-11-25')
        self.assertEqual(captured['params'][7], '2027-01-25')
        self.assertEqual(captured['params'][10], 'activo')
        self.assertIsNone(captured['params'][2])
        self.assertIsNone(captured['params'][5])

    def test_owner_renewal_reactivates_expired_company(self):
        import routes.admin_companies as companies

        owner = app_module.User(
            31, 'Dueño', 'dueno@clinicrd.com', 'Administrador', tenant_id=None,
        )
        empresa = {
            'id': 3,
            'nombre': 'CAIDSLASCHARCAS',
            'razon_social': 'CAIDSLASCHARCAS',
            'rnc': '101140895',
            'telefono': '8093592572',
            'email': 'dra.winnieramirez@gmail.com',
            'direccion': None,
            'fecha_inicio': date(2026, 11, 25),
            'fecha_fin': date(2026, 12, 25),
            'licencias_totales': 5,
            'plan': 'empresarial',
            'estado': 'suspendido',
            'tipo_empresa': 'centro_salud',
        }
        captured = {}

        def fake_update(query, params=None):
            captured['params'] = params

        with app_module.app.test_request_context(
            '/admin/empresas/editar/3',
            method='POST',
            data={
                'nombre': 'CAIDSLASCHARCAS',
                'razon_social': 'CAIDSLASCHARCAS',
                'rnc': '101140895',
                'telefono': '8093592572',
                'email': 'dra.winnieramirez@gmail.com',
                'direccion': '',
                'tipo_empresa': 'centro_salud',
                'fecha_inicio': '2026-11-25',
                'fecha_fin': '2027-03-31',
                'licencias_totales': '5',
                'plan': 'empresarial',
                'estado': 'suspendido',
            },
        ):
            with (
                patch.object(companies, 'current_user', owner),
                patch.object(companies, 'get_current_tenant_id', return_value=None),
                patch.object(companies, 'execute_query', return_value=empresa),
                patch.object(companies, 'execute_update', side_effect=fake_update),
                patch.object(companies, 'flash'),
                patch(
                    'services.identificadores.error_rnc_en_otra_empresa',
                    return_value=None,
                ),
                patch(
                    'services.company_email_change.asegurar_columnas_cambio_correo',
                ),
                patch(
                    'services.company_email_change.solicitar_cambio_correo_empresa',
                    return_value=('igual', None),
                ),
            ):
                companies.admin_empresas_editar.__wrapped__(3)

        self.assertEqual(captured['params'][7], '2027-03-31')
        self.assertEqual(captured['params'][10], 'activo')

    def test_form_does_not_render_null_as_none(self):
        import routes.admin_companies as companies

        empresa = companies._empresa_para_formulario({
            'rnc': None,
            'direccion': None,
            'nombre': 'Clinica',
            'razon_social': 'Clinica',
            'telefono': '8093592572',
            'email': 'a@example.com',
            'fecha_inicio': date(2026, 11, 25),
            'fecha_fin': date(2026, 12, 25),
        })
        self.assertEqual(empresa['rnc'], '')
        self.assertEqual(empresa['direccion'], '')
        self.assertEqual(empresa['fecha_inicio'], '2026-11-25')
        self.assertEqual(empresa['fecha_fin'], '2026-12-25')

    def test_factura_suma_plan_y_licencias_adicionales(self):
        from decimal import Decimal

        tasa = {'compra': Decimal('60'), 'fecha': 'prueba'}
        self.assertEqual(
            platform_service.licencias_adicionales_cobrables('profesional', 3),
            1,
        )
        self.assertEqual(
            platform_service.licencias_adicionales_cobrables('basico', 4),
            0,
        )
        self.assertEqual(
            platform_service.monto_suscripcion_dop('profesional', 3, tasa=tasa),
            Decimal('2220.00'),
        )
        self.assertEqual(
            platform_service.monto_suscripcion_dop('empresarial', 5, tasa=tasa),
            Decimal('3600.00'),
        )
        self.assertEqual(
            platform_service.monto_suscripcion_dop('basico', 4, tasa=tasa),
            Decimal('1200.00'),
        )

    def test_formulario_factura_arma_plan_y_extras(self):
        plantilla = (
            Path(app_module.__file__).resolve().parent
            / 'templates'
            / 'admin'
            / 'plataforma'
            / 'factura_form.html'
        ).read_text(encoding='utf-8')
        self.assertIn('id="licencias_adicionales"', plantilla)
        self.assertIn('Cómo se arma el monto', plantilla)
        self.assertIn('1 adicional', plantilla)
        self.assertIn('data-extras=', plantilla)
        self.assertIn("plan.addEventListener('change'", plantilla)
        self.assertNotIn('Centro médico · {{ precios.planes.empresarial.mensual_usd }} · {{ precios.planes.empresarial.mensual_dop }}', plantilla)

    def test_periodo_factura_cubre_el_mes_completo(self):
        from routes.platform import _periodo_mes_facturacion

        inicio, fin = _periodo_mes_facturacion(date(2026, 12, 29))
        self.assertEqual(inicio, date(2026, 12, 1))
        self.assertEqual(fin, date(2026, 12, 31))

    def test_verificacion_no_marca_al_dueno_sin_tenant(self):
        fuente = (
            Path(app_module.__file__).resolve().parent
            / 'routes'
            / 'admin_companies.py'
        ).read_text(encoding='utf-8')
        self.assertNotIn(
            'WHERE tenant_id IS NULL OR tenant_id=0',
            fuente,
        )
        self.assertIn('usuarios con tenant_id inválido', fuente)
        self.assertIn('u.tenant_id IS NOT NULL AND e.id IS NULL', fuente)


if __name__ == '__main__':
    unittest.main()
