# Seguridad

## Cómo avisar de un fallo

No abras una incidencia pública. Usa una de estas dos vías:

- **GitHub (preferida):** [envía un aviso privado](https://github.com/aadrover/vigiatls/security/advisories/new).
- **Correo:** andreu@securizando.com.

Explica qué ocurre, cómo reproducirlo y qué consecuencias tiene. Si puedes, pruébalo en tu propia copia y no en [tls.securizando.com](https://tls.securizando.com). No hagas pruebas que puedan dejar la web sin servicio ni afectar a terceros.

Es un proyecto personal y no hay recompensas económicas. Si quieres, te mencionaré al publicar la corrección.

## Versiones

Solo se corrige la última versión, la de la rama `main`.

## Qué interesa especialmente

- Llegar a redes internas o a puertos no previstos (SSRF).
- Dar por válido un certificado revocado o una respuesta falsificada.
- Inyectar contenido en la página desde un dominio o un certificado.
- Agotar el servidor o saltarse los límites de uso.
- Acceder a la carpeta `inc`.
