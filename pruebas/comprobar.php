<?php
declare(strict_types=1);
error_reporting(E_ALL);
$inc = dirname(__DIR__) . '/web/inc';
require "$inc/comprobador.php";
$mal = 0;
function prueba(string $n, mixed $sale, mixed $esperado): void {
    global $mal;
    $ok = $sale === $esperado;
    $mal += !$ok;
    echo $ok ? '  bien  ' : '  MAL   ', $n, $ok ? '' : ': sale ' . json_encode($sale, 256) . ' y se esperaba ' . json_encode($esperado, 256), "\n";
}

echo "Entradas\n";
foreach (['https://Ejemplo.com/a?b' => 'ejemplo.com', 'ejemplo.com.' => 'ejemplo.com', 'niño.es' => 'xn--nio-8ma.es', 'ejemplo.com:8080' => null, '127.0.0.1' => null,
    'localhost' => null, 'a.internal' => null, 'a@b.com' => null, 'http://[::1]/' => null, '2130706433' => null, '<script>.com' => null, '0x7f.1' => null] as $e => $s)
    prueba((string)$e, normalizar_dominio((string)$e)[0], $s);

echo "Direcciones IP\n";
foreach (['8.8.8.8' => true, '2606:4700::1111' => true, '10.0.0.1' => false, '169.254.169.254' => false, '100.64.0.1' => false, '192.168.1.1' => false, '0.0.0.0' => false,
    '224.0.0.1' => false, '198.18.0.1' => false, '::1' => false, '::ffff:10.0.0.1' => false, '64:ff9b::a00:1' => false, '2002:a00:1::' => false, '2001::1' => false, 'fd00::1' => false, 'fe80::1' => false] as $ip => $s)
    prueba($ip, ip_publica($ip), $s);

echo "Descargas que se deben rechazar\n";
foreach (['http://127.0.0.1/a', 'http://169.254.169.254/latest', 'https://ejemplo.com/a', 'http://ejemplo.com:8080/a', 'file:///etc/passwd', 'http://a@ejemplo.com/x', "http://ejemplo.com/a\r\nX: y", 'http://localhost/x'] as $u)
    prueba(json_encode($u, 64), descargar($u, null, 2), null);

echo "Revocación\n";
putenv('VIGIA_RAICES=ca2.pem');
foreach (json_decode(file_get_contents('casos.json')) as [$n, $esperado]) {
    preg_match_all('~-----BEGIN.+?-----END CERTIFICATE-----~s', file_get_contents("r_$n.pem"), $m);
    $r = revocacion(array_map('openssl_x509_read', $m[0]), microtime(true) + 20, function ($u, $q) use ($n) {
        $f = "r_$n." . ($q === null ? 'crl' : 'ocsp');
        return is_file($f) ? file_get_contents($f) : null;
    });
    prueba($n, $r['estado'], $esperado);
}

if (in_array('--sin-tls', $argv, true)) echo "Servidores TLS: omitidos\n";
else {
    echo "Servidores TLS\n";
    putenv('VIGIA_RAICES=ca.pem');
    // Solo se indican los puntos que no salen "bien". Los certificados de laboratorio no dicen donde consultar su revocacion.
    $rev = ['Revocación' => 'dato'];
    $casos = [
        'bueno' => $rev, 'caducado' => ['Caducidad' => 'mal', 'Confianza' => 'dato'], 'caduca pronto' => ['Caducidad' => 'ojo'] + $rev, 'comodín' => $rev,
        'otro nombre' => ['Nombre' => 'mal'] + $rev, 'sin intermedio' => ['Confianza' => 'mal'], 'P-256 que llega a marzo' => ['Chrome y las claves P-256' => 'ojo'] + $rev,
        'P-256 que caduca antes' => ['Chrome y las claves P-256' => 'dato'] + $rev, 'raíz P-256' => ['Chrome y las claves P-256' => 'ojo'] + $rev,
        'clave débil' => ['Clave y firma' => 'mal'] + $rev, 'autofirmado' => ['Confianza' => 'mal'], 'TLS 1.0 a 1.2' => ['Versiones de TLS' => 'ojo', 'Cifrado post-cuántico' => 'dato'] + $rev,
        'sin post-cuántico' => ['Cifrado post-cuántico' => 'dato'] + $rev, 'dos, uno P-256' => ['Chrome y las claves P-256' => 'ojo'] + $rev, 'dos, uno P-256 corto' => ['Chrome y las claves P-256' => 'dato'] + $rev,
        'dos, uno caducado' => ['Caducidad' => 'mal', 'Confianza' => 'dato'], 'dos buenos' => $rev, 'solo ECDSA' => $rev, 'no habla TLS' => 'error', 'puerto cerrado' => 'error',
    ];
    $i = 0;
    foreach ($casos as $n => $esperado) {
        $r = analizar('web.ejemplo.com', '127.0.0.1', 9100 + $i++);
        if (isset($r['error'])) { prueba($n, 'error', $esperado); continue; }
        $sale = [];
        // El corte de Chrome se simula a 75 dias vista, para que el resultado no dependa de cuando se ejecute.
        foreach (interpretar($r, time(), time() + 75 * 86400) as $p) if ($p[1] !== 'bien') $sale[$p[0]] = $p[1];
        ksort($sale); if (is_array($esperado)) ksort($esperado);
        prueba($n, $sale, $esperado);
    }
    $t = microtime(true);
    prueba('respuesta byte a byte: sin determinar', sonda('web.ejemplo.com', '127.0.0.1', 9130, 0x0304, null, 1.0), null);
    prueba('respuesta byte a byte: respeta el tiempo', microtime(true) - $t < 2.5, true);
}
echo $mal ? "\n$mal pruebas fallan\n" : "\nTodas las pruebas salen bien\n";
exit($mal ? 1 : 0);
