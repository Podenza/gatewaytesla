# Gateway de Sesiones · Visagi / InfoCert / FinOps

Mantiene vivas las sesiones de las 3 apps y las expone por un **proxy protegido**, para que los
agentes consuman sin conocer las credenciales. Pensado para desplegar en **Render** (plan de pago,
porque el Free duerme y rompe el keep-alive).

## Qué hace
- **InfoCert**: re-login automático (user/pass → JWT) al 80% de vida. Cero intervención.
- **Visagi**: heartbeat cada 4 min (la cookie se renueva sola). Cero intervención.
- **FinOps**: usa la cookie subida (dura ~23 h). Cuando caduca → estado `NEEDS_HUMAN`; se re-sube
  tras correr el login headless local (ver abajo). ~1 vez al día.
- **Proxy**: `GET/POST https://<gateway>/visagi/<ruta>` (idem `/infocert/`, `/finops/`) reenvía a la
  app real con las credenciales frescas. Requiere `Authorization: Bearer <GATEWAY_TOKEN>`.
- **/status**: público, sin secretos — muestra el estado (OK / NEEDS_HUMAN / ERROR) de cada app.

## Desplegar en Render (una vez)
1. Sube este repo (carpeta `gateway/`) a un repo Git que Render pueda ver (GitHub de Podenza).
2. En Render: **New → Blueprint**, elige el repo. El `render.yaml` crea el web service + disco.
3. En el dashboard, define las env vars secretas (marcadas `sync:false`):
   - `GATEWAY_TOKEN`  = un token largo aleatorio (el que usarán los agentes).
   - `INFOCERT_USER`, `INFOCERT_PASS`, `INFOCERT_BEARER`, `INFOCERT_COOKIE`.
   - `VISAGI_COOKIE`, `VISAGI_XSRF`.
   - `FINOPS_COOKIE`.
   (Los valores actuales salen de `visagi-crawler/*.session.json`.)
4. Deploy. Verifica `https://<gateway>.onrender.com/status`.

> Alternativa sin Blueprint: crear un Web Service Node apuntando al repo, start `node server.mjs`,
> health check `/status`, y cargar las mismas env vars.

## Consumir el gateway (desde los agentes / local)
```
GET  https://<gateway>.onrender.com/visagi/Rest/Users/CurrentUserGuid   (Bearer GATEWAY_TOKEN)
GET  https://<gateway>.onrender.com/infocert/me                          (Bearer GATEWAY_TOKEN)
GET  https://<gateway>.onrender.com/finops/user                          (Bearer GATEWAY_TOKEN)
```
El agente apunta `GATEWAY_URL` + `GATEWAY_TOKEN` en vez de usar las cookies directamente.

## Mantener FinOps (1 vez al día, cuando /status diga NEEDS_HUMAN)
```
cd visagi-crawler
node login_finops_headless.mjs        # login (captcha asistido si aparece)
node subir_finops_al_gateway.mjs      # sube la cookie fresca al gateway
```

## Recaptura de Visagi (si alguna vez /status lo marca NEEDS_HUMAN)
Pega las cookies nuevas del navegador y súbelas a `/admin/visagi` con {cookie, xsrf}.

## Seguridad (IMPORTANTE — banca)
- El gateway concentra credenciales de banca → es el activo más sensible.
- Protegido por `GATEWAY_TOKEN` (Bearer) + TLS de Render. Para restringir por IP hace falta plan Scale.
- Antes de PRODUCCIÓN: aprobación de Seguridad/Compliance y, idealmente, cuentas de servicio en vez
  de credenciales personales. Rotar credenciales tras las pruebas.
- Riesgo a validar al desplegar: que el **WAF Imperva** acepte las peticiones desde la IP de Render
  (las cookies se capturaron desde otra IP). Si bloquea, ver notas en GATEWAY_SESIONES.md.
