<?php
declare(strict_types=1);
@ini_set('display_errors', '0');
@set_time_limit(90);
$c = require __DIR__ . '/inc/config.php';
require __DIR__ . '/inc/comprobador.php';
require __DIR__ . '/inc/almacen.php';
require __DIR__ . '/inc/vista.php';

$valor = ''; $error = null; $r = null;
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $valor = is_string($_POST['d'] ?? null) ? $_POST['d'] : '';
    [$dominio, $error] = normalizar_dominio($valor);
    if (!$error) {
        $valor = $dominio;
        $r = reciente($dominio);
        if (!$r) {
            if (!is_writable(DATOS)) $error = 'Falta un ajuste en el servidor: la carpeta inc/datos no permite escritura.';
            elseif (!permitido('v' . visitante(), $c['limite_por_visitante'])) $error = 'Has hecho muchas comprobaciones seguidas. Espera una hora y vuelve a probar.';
            elseif (!permitido('global', $c['limite_global'])) $error = 'Hay demasiadas comprobaciones en este momento. Prueba dentro de un rato.';
            else recordar($dominio, $r = comprobar($dominio));
        }
        if (isset($r['error'])) { $error = $r['error']; $r = null; }
    }
    if ($error) http_response_code(422);
}
cabecera($c, $r ? "{$r['dominio']} en {$c['nombre']}" : "{$c['nombre']}: comprueba el certificado de tu web", !$valor); ?>
<main>
<div class="portada<?= $r ? ' breve' : '' ?>">
<?= $r ? '' : '<h1>¿Está en regla el certificado de tu web?</h1>' ?>
<?php formulario($valor, $error); ?>
</div>
<?php if ($r) resultado($r); else { ?>
<section class="mira">
<h2>Qué se comprueba</h2>
<dl>
<div><dt>Cuánto le queda</dt><dd>Los certificados duran cada vez menos: desde el 15 de marzo de 2027, los nuevos no pueden pasar de 100 días.</dd></div>
<div><dt>Si los navegadores confían en él</dt><dd>Emisor, nombre del dominio, cadena completa y si se ha revocado.</dd></div>
<div><?php if (time() < P256_CORTE) { ?><dt>Si Chrome lo bloqueará</dt><dd>El 15 de marzo de 2027 dejará de aceptar autoridades con claves P-256.</dd><?php } else { ?><dt>Si Chrome lo bloquea</dt><dd>Desde el 15 de marzo de 2027 no acepta autoridades con claves P-256.</dd><?php } ?></div>
<div><dt>Si está al día</dt><dd>Versiones de TLS y cifrado post-cuántico.</dd></div>
</dl>
</section>
<?php } ?>
</main>
<?php pie($c);
