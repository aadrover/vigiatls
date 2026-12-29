<?php
declare(strict_types=1);

function h(string $t): string { return htmlspecialchars($t, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }

function cabecera(array $c, string $titulo, bool $indexar = true): void {
    header('Content-Type: text/html; charset=utf-8');
    header("Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
    header('Strict-Transport-Security: max-age=31536000'); // un año solo por HTTPS; no afecta a otros subdominios
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    header_remove('X-Powered-By'); ?>
<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= h($titulo) ?></title>
<meta name="description" content="Comprueba gratis el certificado de tu web: caducidad, confianza, versiones de TLS y cifrado post-cuántico, explicado en español.">
<?php if (!$indexar) echo '<meta name="robots" content="noindex">'; ?>
<link rel="icon" href="icono.png" type="image/png">
<link rel="stylesheet" href="estilo.css">
</head>
<body>
<div class="hoja">
<header class="cabecera">
<a class="marca" href="./"><img src="logo.jpg" alt="" width="88" height="88"><span><strong><?= h($c['nombre']) ?></strong><small>Una herramienta de Securizando</small></span></a>
<nav aria-label="Principal"><a href="./">Comprobar</a><a href="como-esta-hecho.php">Cómo está hecho</a><a href="<?= h($c['blog']) ?>">Blog</a><a href="<?= h($c['acerca']) ?>">Acerca de</a></nav>
</header>
<?php }

function pie(array $c): void { ?>
<footer class="pie">
<p>Hecho por <a href="<?= h($c['acerca']) ?>"><?= h($c['autor']) ?></a>, autor de <a href="<?= h($c['blog']) ?>">Securizando</a>.</p>
<p class="enlaces"><a href="<?= h($c['linkedin']) ?>">LinkedIn</a><?php if ($c['codigo']) echo '<a href="' . h($c['codigo']) . '">Código fuente</a>'; ?><a href="privacidad.php">Aviso legal y privacidad</a></p>
</footer>
</div>
</body>
</html>
<?php }

function formulario(string $valor, ?string $error): void { ?>
<form method="post" action="./" class="busca">
<label for="d">Dominio de la web</label>
<div class="campo"><input id="d" name="d" type="text" inputmode="url" autocapitalize="none" autocomplete="off" spellcheck="false" maxlength="500" required placeholder="ejemplo.com" value="<?= h($valor) ?>"<?= $error ? ' aria-invalid="true" aria-describedby="error"' : '' ?>><button>Comprobar</button></div>
<?php if ($error) echo '<p class="error" id="error" role="alert">' . h($error) . '</p>'; ?>
</form>
<?php }

/** Regla de validez: emision, hoy y caducidad a escala. */
function regla(array $r, int $ahora): void {
    $total = max(1, $r['hasta'] - $r['desde']);
    $hoy = max(0, min(100, ($ahora - $r['desde']) / $total * 100));
    $dura = (int)round($total / 86400);
    $aviso = 100 - margen_aviso($dura) / max(1, $dura) * 100;
    $n = fn(float $x) => number_format($x, 2, '.', '');
    $ancla = $hoy < 12 ? 'start' : ($hoy > 88 ? 'end' : 'middle'); ?>
<figure class="regla">
<svg width="100%" height="64" role="img" aria-label="Validez del certificado: del <?= gmdate('d/m/Y', $r['desde']) ?> al <?= gmdate('d/m/Y', $r['hasta']) ?>">
<rect class="r-fondo" x="0" y="30" width="100%" height="22"/>
<rect class="r-aviso" x="<?= $n($aviso) ?>%" y="30" width="<?= $n(100 - $aviso) ?>%" height="22"/>
<rect class="r-usado" x="0" y="30" width="<?= $n($hoy) ?>%" height="22"/>
<line class="r-hoy" x1="<?= $n($hoy) ?>%" x2="<?= $n($hoy) ?>%" y1="22" y2="60"/>
<text class="r-texto" x="<?= $n($hoy) ?>%" y="15" text-anchor="<?= $ancla ?>">Hoy</text>
</svg>
<figcaption><span>Emitido<br><b><?= gmdate('d/m/Y', $r['desde']) ?></b></span><span><?= $r['hasta'] < $ahora ? 'Caducó' : 'Caduca' ?><br><b><?= gmdate('d/m/Y', $r['hasta']) ?></b></span></figcaption>
</figure>
<?php }

function resultado(array $r, ?int $ahora = null): void {
    $ahora ??= time();
    $puntos = interpretar($r, $ahora);
    $estados = array_column($puntos, 1);
    $peor = in_array('mal', $estados) ? 'mal' : (in_array('ojo', $estados) ? 'ojo' : 'bien');
    $frase = ['bien' => 'está en orden', 'ojo' => 'necesita atención', 'mal' => 'tiene un problema'][$peor];
    $palabra = ['bien' => 'Bien', 'ojo' => 'Atención', 'mal' => 'Problema', 'dato' => 'A saber'];
    $orden = ['mal' => 0, 'ojo' => 1, 'bien' => 2, 'dato' => 3];
    // El consejo sobre Chrome va antes que lo que ya esta bien: afecta a la proxima renovacion.
    $peso = fn($x) => $x[1] === 'dato' && str_starts_with($x[0], 'Chrome') ? 1.5 : $orden[$x[1]];
    usort($puntos, fn($a, $b) => $peso($a) <=> $peso($b));
    $pide = array_filter(array_column($puntos, 3)); ?>
<section class="informe <?= $peor ?>" aria-labelledby="veredicto">
<h2 id="veredicto"><span><?= h($r['dominio']) ?></span> <?= $frase ?></h2>
<?php regla($r, $ahora); ?>
<dl class="puntos">
<?php foreach ($puntos as [$t, $e, $x]) echo "<div class=\"p-$e\"><dt>" . h($t) . " <span class=\"sello\">{$palabra[$e]}</span></dt><dd>" . h($x) . "</dd></div>\n"; ?>
</dl>
<?php if ($pide) { ?>
<div class="pedir">
<h3>Qué pedirle a tu proveedor</h3>
<p>Copia este texto y envíaselo a quien lleva tu web.</p>
<pre><?= h("Hola: he revisado el certificado de {$r['dominio']} y habría que hacer lo siguiente:\n\n- " . implode("\n- ", $pide) . "\n\n¿Me confirmáis cuándo estará resuelto? Gracias.") ?></pre>
</div>
<?php } ?>
<details><summary>Datos técnicos</summary>
<dl class="tecnico">
<?php
    $si = fn(?bool $v) => $v === null ? 'sin determinar' : ($v ? 'sí' : 'no');
    foreach ([
        'Emisor' => $r['emisor'], 'Nombres incluidos' => implode(', ', $r['nombres']),
        'Revocación' => ($r['revocacion'] ?? null) ? str_replace('_', ' ', $r['revocacion']['estado']) . ($r['revocacion']['via'] ? " (según {$r['revocacion']['via']})" : '') : 'no consultada',
        'Clave' => $r['clave'], 'Firma' => $r['firma'], 'Segundo certificado' => $r['otro'] ? "{$r['otro']['tipo']}, {$r['otro']['emisor']}" : 'no', 'Certificados de la cadena' => (string)$r['enviados'],
        'TLS 1.3' => $si($r['tls13']), 'TLS 1.2' => $si($r['tls12']), 'TLS 1.1' => $si($r['tls11']), 'TLS 1.0' => $si($r['tls10']),
        'X25519MLKEM768' => $si($r['pq']), 'Comprobado' => gmdate('d/m/Y H:i', $r['momento']) . ' UTC',
    ] as $k => $v) echo '<div><dt>' . h($k) . '</dt><dd>' . h($v) . "</dd></div>\n"; ?>
</dl></details>
</section>
<?php }
