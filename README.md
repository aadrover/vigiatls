# VigíaTLS

[![Pruebas](https://github.com/aadrover/vigiatls/actions/workflows/pruebas.yml/badge.svg?branch=main)](https://github.com/aadrover/vigiatls/actions/workflows/pruebas.yml)

Comprueba el certificado TLS de una web y explica el resultado en lenguaje claro. Es una herramienta de [Securizando](https://securizando.com).

**Pruébala en [tls.securizando.com](https://tls.securizando.com).**

## Qué comprueba

- Caducidad, con un aviso proporcional a la duración del certificado.
- Nombre, cadena de confianza y revocación (CRL y OCSP).
- Si le afecta el bloqueo de autoridades con claves P-256 que Chrome aplica desde el 15 de marzo de 2027.
- Versiones de TLS y cifrado post-cuántico (X25519MLKEM768).
- Los dos certificados, cuando el servidor tiene uno RSA y otro ECDSA.

No busca vulnerabilidades ni sustituye una auditoría.

## Decisiones de seguridad

- **SSRF:** rechaza dominios que resuelven a redes internas y usa la misma IP en todas las conexiones, para evitar el DNS rebinding.
- **Revocación:** la dirección de consulta la escribe el certificado analizado. Solo se visita si la cadena es de confianza, y solo se cree una respuesta firmada y vigente.
- **Detección propia:** los mensajes TLS se construyen a mano, así que detecta TLS 1.0 o post-cuántico aunque el OpenSSL del servidor no los admita.
- **Privacidad:** sin JavaScript, cookies ni recursos externos. La IP no se guarda en los registros de la herramienta.
- **Abuso:** límites por visitante y globales.

Más detalle en [Cómo está hecho](https://tls.securizando.com/como-esta-hecho.php).

## Instalación

Necesita PHP 8.1 o superior con `openssl` y `mbstring` (`intl` para dominios con acentos), y salida a los puertos 80 y 443.

1. Sube el contenido de `web/` a la raíz del alojamiento, incluido `.htaccess`.
2. Da permiso de escritura a `inc/datos`.
3. Edita `inc/config.php`, `privacidad.php` y el logo: son los de Securizando.
4. Comprueba que `/inc/config.php` y `/inc/datos/` devuelven un error 403.

Con un servidor que no lea `.htaccess`, como nginx, bloquea la carpeta `inc` en su configuración.

Para verla en local: `php -S localhost:8000 -t web`

Actualiza `web/inc/raices.pem` (autoridades de confianza de Mozilla) un par de veces al año.

## Pruebas

```bash
./pruebas/ejecutar.sh
```

Crea certificados y servidores de laboratorio y comprueba cada caso: caducados, incompletos, revocados, respuestas falsificadas e intentos de llegar a redes internas.

## Seguridad

Si encuentras un fallo de seguridad, avísame en privado antes de publicarlo. En [SECURITY.md](SECURITY.md) explico cómo.

## Licencia

El código se publica bajo licencia [MIT](LICENSE).

Incluye materiales de terceros con su propia licencia: Open Sans (SIL OFL) y la lista de autoridades de Mozilla, del paquete certifi (MPL 2.0). El logo y el nombre Securizando no se pueden reutilizar.

Desarrollado con ayuda de Claude.
