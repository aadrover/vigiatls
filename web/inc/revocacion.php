<?php
declare(strict_types=1);
/* ¿Ha revocado la autoridad este certificado?
   Se consulta su lista de revocados (CRL) y, si no hay, su servicio OCSP.
   Las direcciones salen del certificado, que controla la web analizada. Por eso solo se consultan
   si la cadena es de confianza, por el puerto 80, a IP publicas, sin redirecciones y con limite de
   tamano. Y como viajan por HTTP, solo se cree una respuesta firmada por la autoridad. */

const REV_MAX = 12 * 1024 * 1024;
const REV_FIRMAS = [
    '2a864886f70d01010b' => OPENSSL_ALGO_SHA256, '2a864886f70d01010c' => OPENSSL_ALGO_SHA384, '2a864886f70d01010d' => OPENSSL_ALGO_SHA512,
    '2a8648ce3d040302' => OPENSSL_ALGO_SHA256, '2a8648ce3d040303' => OPENSSL_ALGO_SHA384, '2a8648ce3d040304' => OPENSSL_ALGO_SHA512,
];

/* ---------- Lectura de DER ---------- */

/** Lee un elemento: [etiqueta, inicio del contenido, fin, inicio del elemento]. Lanza error si no cuadra. */
function der(string $d, int $i, int $fin): array {
    if ($i + 2 > $fin) throw new RuntimeException('DER');
    $e = ord($d[$i]); $l = ord($d[$i + 1]); $c = $i + 2;
    if ($l & 0x80) {
        $n = $l & 0x7F;
        if ($n < 1 || $n > 4 || $c + $n > $fin) throw new RuntimeException('DER');
        for ($l = 0; $n--; $c++) $l = $l << 8 | ord($d[$c]);
    }
    if ($c + $l > $fin) throw new RuntimeException('DER');
    return [$e, $c, $c + $l, $i];
}

/** Elementos contenidos en otro. */
function der_hijos(string $d, array $p): array {
    $h = [];
    for ($i = $p[1]; $i < $p[2]; $i = end($h)[2]) $h[] = der($d, $i, $p[2]);
    return $h;
}

function der_valor(string $d, array $e): string { return substr($d, $e[1], $e[2] - $e[1]); }
function der_entero(string $d, array $e): string { return substr($d, $e[3], $e[2] - $e[3]); }

function der_fecha(string $d, array $e): int {
    $v = der_valor($d, $e);
    if ($e[0] === 0x17) $v = ((int)substr($v, 0, 2) < 50 ? '20' : '19') . $v;
    $f = DateTime::createFromFormat('!YmdHis\Z', $v, new DateTimeZone('UTC'));
    if (!$f) throw new RuntimeException('fecha');
    return $f->getTimestamp();
}

function der_poner(int $etiqueta, string $c): string {
    $n = strlen($c);
    return chr($etiqueta) . ($n < 128 ? chr($n) : ($n < 256 ? "\x81" . chr($n) : "\x82" . pack('n', $n))) . $c;
}

function pem_a_der($cert): string {
    openssl_x509_export($cert, $pem);
    return base64_decode(preg_replace('~-----[^-]+-----|\s~', '', $pem));
}

/** Comprueba la firma de una estructura [datos, algoritmo, firma]. */
function firma_valida(string $d, array $partes, $cert): bool {
    $oid = bin2hex(der_valor($d, der_hijos($d, $partes[1])[0]));
    if (!isset(REV_FIRMAS[$oid])) return false;
    return openssl_verify(der_entero($d, $partes[0]), substr(der_valor($d, $partes[2]), 1), openssl_pkey_get_public($cert), REV_FIRMAS[$oid]) === 1;
}

/* ---------- Descarga ---------- */

/** Peticion HTTP minima a una IP ya comprobada. Devuelve el cuerpo o null. */
function pedir_http(string $host, string $ip, int $puerto, string $ruta, ?string $cuerpo, float $espera): ?string {
    $hasta = microtime(true) + $espera;
    $s = @stream_socket_client('tcp://' . direccion($ip, $puerto), $n, $e, min(4.0, $espera));
    if (!$s) return null;
    $q = ($cuerpo === null ? 'GET' : 'POST') . " $ruta HTTP/1.0\r\nHost: $host\r\nUser-Agent: VigiaTLS (+https://tls.securizando.com)\r\nConnection: close\r\n"
        . ($cuerpo === null ? '' : "Content-Type: application/ocsp-request\r\nContent-Length: " . strlen($cuerpo) . "\r\n") . "\r\n" . $cuerpo;
    fwrite($s, $q);
    $r = '';
    while (!feof($s)) {
        $queda = $hasta - microtime(true);
        if ($queda <= 0 || strlen($r) > REV_MAX) { fclose($s); return null; }
        stream_set_timeout($s, 0, (int)min(999999, $queda * 1e6));
        $x = fread($s, 65536);
        if ($x === false) break;
        $r .= $x;
    }
    fclose($s);
    $p = strpos($r, "\r\n\r\n");
    if ($p === false || !preg_match('~^HTTP/1\.[01] 200 ~', $r)) return null;
    $cab = substr($r, 0, $p);
    $c = substr($r, $p + 4);
    if (preg_match('~^Content-Length:\s*(\d+)~mi', $cab, $m) && strlen($c) !== (int)$m[1]) return null;
    return stripos($cab, "\r\ntransfer-encoding:") === false ? $c : null;
}

function descargar(string $url, ?string $cuerpo, float $espera): ?string {
    $u = parse_url($url);
    if (!$u || ($u['scheme'] ?? '') !== 'http' || ($u['port'] ?? 80) !== 80 || isset($u['user']) || preg_match('~[\x00-\x20\x7f-\xff]~', $url)) return null;
    [$host, $e] = normalizar_dominio($u['host'] ?? '');
    if ($e) return null;
    [$ip, $e] = resolver($host);
    return $e ? null : pedir_http($host, $ip, 80, ($u['path'] ?? '/') . (isset($u['query']) ? '?' . $u['query'] : ''), $cuerpo, $espera);
}

/* ---------- Consulta ---------- */

/** Busca el numero de serie en una CRL. Devuelve fecha de revocacion, false si no esta, o null si no es fiable. */
function mirar_crl(string $d, string $serie, $emisor, string $url, int $ahora): int|false|null {
    if (str_starts_with($d, '-----BEGIN')) $d = (string)base64_decode(preg_replace('~-----[^-]+-----|\s~', '', $d));
    $partes = der_hijos($d, der($d, 0, strlen($d)));
    if (count($partes) !== 3 || !firma_valida($d, $partes, $emisor)) return null;
    // Solo los primeros niveles: la lista puede tener cientos de miles de entradas.
    $t = der_hijos($d, $partes[0]);
    $i = $t[0][0] === 0x02 ? 1 : 0;
    $i += 2;
    $desde = der_fecha($d, $t[$i++]);
    if (!isset($t[$i]) || !in_array($t[$i][0], [0x17, 0x18], true)) return null;
    if ($desde > $ahora + 300 || der_fecha($d, $t[$i++]) < $ahora) return null;
    $lista = isset($t[$i]) && $t[$i][0] === 0x30 ? $t[$i++] : null;
    // Si es un trozo de la lista completa, debe ser el que corresponde a este certificado.
    $ext = isset($t[$i]) ? der_valor($d, $t[$i]) : '';
    if (str_contains($ext, "\x55\x1d\x1c") && str_contains($ext, 'http') && !str_contains($ext, $url)) return null;
    if (!$lista || strpos($d, $serie, $lista[1]) === false) return false;
    for ($p = $lista[1]; $p < $lista[2]; $p = $x[2]) {
        $x = der($d, $p, $lista[2]);
        $s = der($d, $x[1], $x[2]);
        if (der_entero($d, $s) === $serie) return der_fecha($d, der($d, $s[2], $x[2]));
    }
    return false;
}

function peticion_ocsp(string $hoja, string $emisor, string $serie): string {
    $campos = function (string $c): array {
        $t = der_hijos($c, der_hijos($c, der($c, 0, strlen($c)))[0]);
        return $t[0][0] === 0xA0 ? array_slice($t, 1) : $t;
    };
    $nombre = der_entero($hoja, $campos($hoja)[2]);
    $clave = substr(der_valor($emisor, der_hijos($emisor, $campos($emisor)[5])[1]), 1);
    $sha1 = der_poner(0x30, "\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00");
    $id = der_poner(0x30, $sha1 . der_poner(4, sha1($nombre, true)) . der_poner(4, sha1($clave, true)) . $serie);
    return der_poner(0x30, der_poner(0x30, der_poner(0x30, der_poner(0x30, $id))));
}

function mirar_ocsp(string $d, string $serie, $emisor, int $ahora): int|false|null {
    $r = der_hijos($d, der($d, 0, strlen($d)));
    if (der_valor($d, $r[0]) !== "\x00" || !isset($r[1])) return null;
    $b = der_hijos($d, der_hijos($d, $r[1])[0]);
    if (bin2hex(der_valor($d, $b[0])) !== '2b0601050507300101') return null;
    $partes = der_hijos($d, der($d, $b[1][1], $b[1][2]));
    $ok = firma_valida($d, $partes, $emisor);
    if (!$ok && isset($partes[3])) foreach (der_hijos($d, der_hijos($d, $partes[3])[0]) as $c) {   // firmante delegado por la autoridad
        $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode(der_entero($d, $c)), 64, "\n") . "-----END CERTIFICATE-----\n";
        $p = openssl_x509_parse($pem);
        if ($p && openssl_x509_verify($pem, $emisor) === 1 && str_contains($p['extensions']['extendedKeyUsage'] ?? '', 'OCSP Signing')
            && $p['validFrom_time_t'] <= $ahora && $p['validTo_time_t'] >= $ahora && firma_valida($d, $partes, $pem)) { $ok = true; break; }
    }
    if (!$ok) return null;
    foreach (der_hijos($d, $partes[0]) as $x) if ($x[0] === 0x30) foreach (der_hijos($d, $x) as $u) {
        $c = der_hijos($d, $u);
        if (count($c) < 3 || $c[0][0] !== 0x30) continue;
        $id = der_hijos($d, $c[0]);
        if (der_entero($d, end($id)) !== $serie) continue;
        if (der_fecha($d, $c[2]) > $ahora + 300 || (isset($c[3]) && $c[3][0] === 0xA0 && der_fecha($d, der_hijos($d, $c[3])[0]) < $ahora)) return null;
        return match ($c[1][0]) { 0x80 => false, 0xA1 => der_fecha($d, der_hijos($d, $c[1])[0]), default => null };
    }
    return null;
}

/** La cadena enviada enlaza firma a firma hasta una autoridad reconocida. */
function cadena_fiable(array $cadena): bool {
    for ($i = 0; $i + 1 < count($cadena); $i++) {
        if (openssl_x509_verify($cadena[$i], $cadena[$i + 1]) !== 1) return false;
        if (!str_contains(openssl_x509_parse($cadena[$i + 1])['extensions']['basicConstraints'] ?? '', 'CA:TRUE')) return false;
    }
    return count($cadena) > 1 && buscar_raiz(end($cadena)) !== null;
}

/** Devuelve ['estado' => revocado|vigente|sin_datos|fallo, 'fecha' => ?int, 'via' => ?string]. */
function revocacion(array $cadena, float $limite, ?callable $traer = null): array {
    $traer ??= 'descargar';
    $nada = fn(string $e) => ['estado' => $e, 'fecha' => null, 'via' => null];
    if (!cadena_fiable($cadena)) return $nada('fallo');
    $p = openssl_x509_parse($cadena[0]);
    $hex = $p['serialNumberHex'];
    $n = ltrim((string)hex2bin(strlen($hex) % 2 ? "0$hex" : $hex), "\x00");
    $serie = der_poner(2, ($n === '' || ord($n[0]) > 127 ? "\x00" : '') . $n);
    preg_match_all('~URI:(http://\S+)~', $p['extensions']['crlDistributionPoints'] ?? '', $crl);
    preg_match_all('~OCSP - URI:(http://\S+)~', $p['extensions']['authorityInfoAccess'] ?? '', $ocsp);
    if (!$crl[1] && !$ocsp[1]) return $nada('sin_datos');

    $vias = [];
    if ($crl[1]) $vias[] = ['CRL', $crl[1][0]];
    if ($ocsp[1]) $vias[] = ['OCSP', $ocsp[1][0]];
    foreach ($vias as [$via, $url]) {
        $queda = min(8.0, $limite - microtime(true));
        if ($queda < 1) break;
        try {
            $q = $via === 'OCSP' ? peticion_ocsp(pem_a_der($cadena[0]), pem_a_der($cadena[1]), $serie) : null;
            $d = $traer($url, $q, $queda);
            if ($d === null || $d === '') continue;
            $f = $via === 'CRL' ? mirar_crl($d, $serie, $cadena[1], $url, time()) : mirar_ocsp($d, $serie, $cadena[1], time());
            if ($f !== null) return ['estado' => $f === false ? 'vigente' : 'revocado', 'fecha' => $f ?: null, 'via' => $via];
        } catch (Throwable) { continue; }                         // respuesta mal formada: probar la siguiente via
    }
    return $nada('fallo');
}
