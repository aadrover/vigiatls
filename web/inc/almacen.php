<?php
declare(strict_types=1);
// Limites de uso y resultados recientes, en archivos. No se guarda ninguna IP en claro.
const DATOS = __DIR__ . '/datos';

function sal_diaria(): string {
    $f = DATOS . '/sal-' . gmdate('Ymd') . '.php';
    if (!is_file($f)) @file_put_contents($f, "<?php return '" . bin2hex(random_bytes(32)) . "';\n", LOCK_EX);
    return (string)@include $f;
}

/** Suma un uso y dice si se respeta el maximo por hora. */
function permitido(string $clave, int $max): bool {
    $h = @fopen(DATOS . '/uso-' . hash_hmac('sha256', $clave, sal_diaria()), 'c+');
    if (!$h || !flock($h, LOCK_EX)) return false;
    $usos = array_filter(explode(',', (string)stream_get_contents($h)), fn($t) => (int)$t > time() - 3600);
    $ok = count($usos) < $max;
    if ($ok) $usos[] = time();
    ftruncate($h, 0); rewind($h); fwrite($h, implode(',', $usos)); fclose($h);
    return $ok;
}

/** En IPv6 cuenta la red /64, porque una sola persona dispone de todas sus direcciones. */
function visitante(): string {
    $b = @inet_pton($_SERVER['REMOTE_ADDR'] ?? '') ?: '';
    return bin2hex(strlen($b) === 16 ? substr($b, 0, 8) : $b);
}

function reciente(string $dominio): ?array {
    $f = DATOS . '/res-' . hash('sha256', $dominio);
    if (!is_file($f) || filemtime($f) < time() - 300) return null;
    return json_decode((string)file_get_contents($f), true) ?: null;
}

function recordar(string $dominio, array $r): void {
    @file_put_contents(DATOS . '/res-' . hash('sha256', $dominio), json_encode($r, JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
    foreach (glob(DATOS . '/{res,uso,sal}-*', GLOB_BRACE) ?: [] as $f) if (filemtime($f) < time() - 172800) @unlink($f);
}
