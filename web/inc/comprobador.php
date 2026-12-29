<?php
declare(strict_types=1);
require_once __DIR__ . '/revocacion.php';

const P256_CORTE = 1805068800; // 15/03/2027 00:00 UTC

/* ---------- Entrada y red ---------- */

/** Devuelve [dominio, error]. */
function normalizar_dominio(string $t): array {
    $t = trim($t);
    if ($t === '') return [null, 'Escribe un dominio, por ejemplo ejemplo.com.'];
    if (strlen($t) > 500) return [null, 'Ese texto es demasiado largo para ser un dominio.'];
    $t = preg_replace('~^[a-z][a-z0-9+.-]*://~i', '', $t);
    $t = preg_split('~[/?#\\\\]~', $t)[0];
    if (str_contains($t, '@')) return [null, 'Eso parece un correo. Escribe solo el dominio, por ejemplo ejemplo.com.'];
    if (preg_match('~^(.*):(\d+)$~', $t, $m)) {
        if ($m[2] !== '443') return [null, 'Solo se comprueba el puerto 443, el de las webs seguras.'];
        $t = $m[1];
    }
    $t = rtrim(mb_strtolower($t, 'UTF-8'), '.');
    if (preg_match('~[^\x00-\x7f]~', $t)) {
        $t = function_exists('idn_to_ascii') ? (string)idn_to_ascii($t, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46) : '';
    }
    $ok = strlen($t) <= 253
        && preg_match('~^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$~D', $t)
        && !preg_match('~\.(local|localhost|internal|lan|home|corp|intranet|test|invalid|onion|arpa)$~', $t);
    return $ok ? [$t, null] : [null, 'Ese dominio no es válido. Prueba con el formato ejemplo.com, sin espacios.'];
}

function ip_publica(string $ip): bool {
    $f = defined('FILTER_FLAG_GLOBAL_RANGE') ? FILTER_FLAG_GLOBAL_RANGE : FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
    if (!filter_var($ip, FILTER_VALIDATE_IP, $f | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return false;
    $b = inet_pton($ip);
    if (strlen($b) === 4) {
        $n = ord($b[0]);
        return $n < 224 && !($n === 100 && (ord($b[1]) & 0xC0) === 64) && !($n === 198 && (ord($b[1]) & 0xFE) === 18);
    }
    // IPv6: solo 2000::/3, y fuera los rangos que pueden esconder una IPv4 (Teredo y 6to4)
    return (ord($b[0]) & 0xE0) === 0x20 && !str_starts_with($b, "\x20\x01\x00\x00") && !str_starts_with($b, "\x20\x02");
}

/** Devuelve [ip, error]. La IP elegida se usa en todas las conexiones (evita DNS rebinding). */
function resolver(string $host): array {
    $ips = array_column(@dns_get_record($host, DNS_A) ?: [], 'ip') ?: (@gethostbynamel($host) ?: []);
    $ips = array_merge($ips, array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6'));
    if (!$ips) return [null, 'Ese dominio no existe o no apunta a ninguna web. Revisa si está bien escrito.'];
    foreach ($ips as $ip) if (!ip_publica($ip)) return [null, 'Ese dominio apunta a una red interna, así que no se puede comprobar desde Internet.'];
    return [$ips[0], null];
}

function direccion(string $ip, int $puerto): string {
    return (str_contains($ip, ':') ? "[$ip]" : $ip) . ":$puerto";
}

/* ---------- Certificado ---------- */

/** Conexion TLS. Devuelve [certificados|null, texto de los errores]. */
function conectar_tls(string $host, string $ip, int $puerto, bool $validar, float $espera, ?string $tipo = null): array {
    if ($espera <= 0.5) return [null, 'sin tiempo'];
    // Con $tipo se pide solo un certificado RSA o ECDSA (TLS 1.2 permite elegirlo por el cifrado).
    $solo = $tipo ? ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT] : [];
    $ctx = stream_context_create(['ssl' => $solo + [
        'peer_name' => $host, 'SNI_enabled' => true, 'verify_peer' => $validar, 'verify_peer_name' => false, 'cafile' => archivo_raices(),
        'capture_peer_cert' => true, 'capture_peer_cert_chain' => true, 'ciphers' => ($tipo ? "a$tipo:!aNULL:!eNULL" : 'DEFAULT') . ':@SECLEVEL=0',
    ]]);
    $err = '';
    set_error_handler(function ($n, $m) use (&$err) { $err .= $m . "\n"; return true; });
    $s = stream_socket_client('ssl://' . direccion($ip, $puerto), $n, $e, $espera, STREAM_CLIENT_CONNECT, $ctx);
    restore_error_handler();
    if (!$s) return [null, $err . $e];
    $o = stream_context_get_params($s)['options']['ssl'];
    fclose($s);
    return [$o['peer_certificate_chain'] ?? [$o['peer_certificate']], ''];
}

function nombre_coincide(string $host, array $cert): bool {
    foreach (explode(',', $cert['extensions']['subjectAltName'] ?? '') as $n) {
        $n = trim($n);
        if (!str_starts_with($n, 'DNS:')) continue;
        $n = strtolower(substr($n, 4));
        if ($n === $host) return true;
        if (str_starts_with($n, '*.') && str_contains($host, '.') && substr($host, strpos($host, '.')) === substr($n, 1)) return true;
    }
    return false;
}

function clave($cert): array {
    $k = openssl_pkey_get_public($cert);
    $d = $k ? openssl_pkey_get_details($k) : false;
    if (!$d) return ['desconocida', 0, ''];
    if ($d['type'] === OPENSSL_KEYTYPE_RSA) return ['RSA', $d['bits'], ''];
    if ($d['type'] === OPENSSL_KEYTYPE_EC) return ['ECDSA', $d['bits'], $d['ec']['curve_name'] ?? ''];
    return ['otra', $d['bits'], ''];
}

/** Autoridades de confianza: las de Mozilla incluidas aqui, para no depender del hosting. */
function archivo_raices(): string { return getenv('VIGIA_RAICES') ?: __DIR__ . '/raices.pem'; }

/** Busca la raiz que firma el ultimo certificado enviado. */
function buscar_raiz($ultimo): mixed {
    $emisor = openssl_x509_parse($ultimo)['issuer'];
    preg_match_all('~-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----~s', (string)file_get_contents(archivo_raices()), $m);
    foreach ($m[0] as $pem) {
        $p = openssl_x509_parse($pem);
        if ($p && $p['subject'] == $emisor && openssl_x509_verify($ultimo, $pem) === 1) return openssl_x509_read($pem);
    }
    return null;
}

/** Nombres de las autoridades de la cadena (raiz incluida) que usan una clave P-256. */
function autoridades_p256(array $cadena): array {
    $ca = array_filter(array_slice($cadena, 1), fn($c) => str_contains(openssl_x509_parse($c)['extensions']['basicConstraints'] ?? '', 'CA:TRUE'));
    if ($raiz = buscar_raiz(end($cadena))) $ca[] = $raiz;
    $n = [];
    foreach ($ca as $c) if (clave($c)[2] === 'prime256v1') $n[] = nombre(openssl_x509_parse($c)['subject']);
    return array_values(array_unique($n));
}

/* ---------- Sondas TLS hechas a mano ---------- */

/** Lee hasta $n bytes sin pasar de la hora $hasta, aunque el servidor responda byte a byte. */
function leer_bytes($s, int $n, float $hasta): string {
    $b = '';
    while (strlen($b) < $n) {
        $queda = $hasta - microtime(true);
        if ($queda <= 0) break;
        stream_set_timeout($s, (int)$queda, (int)(($queda - (int)$queda) * 1e6));
        $x = fread($s, $n - strlen($b));
        if ($x === false || $x === '') break;
        $b .= $x;
    }
    return $b;
}

/**
 * Envia un ClientHello que solo ofrece una version (y, si se indica, un solo grupo de claves).
 * Asi se detecta TLS 1.0 o post-cuantico aunque el OpenSSL del hosting no los admita.
 * Devuelve true, false o null (no se ha podido saber).
 */
function sonda(string $host, string $ip, int $puerto, int $version, ?int $grupo, float $espera): ?bool {
    if ($espera <= 0.5) return null;
    $ext = fn(int $t, string $d) => pack('nn', $t, strlen($d)) . $d;
    $lista = "\x00" . pack('n', strlen($host)) . $host;
    $grupos = pack('n*', ...($grupo ? [$grupo] : [0x001D, 0x0017, 0x0018]));
    $firmas = pack('n*', 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0203, 0x0201);
    $e = $ext(0, pack('n', strlen($lista)) . $lista) . $ext(10, pack('n', strlen($grupos)) . $grupos);
    if ($version >= 0x0303) $e .= $ext(13, pack('n', strlen($firmas)) . $firmas);
    if ($version === 0x0304) {
        $cifrados = [0x1301, 0x1302, 0x1303];
        $e .= $ext(43, "\x02\x03\x04") . $ext(51, "\x00\x00");
    } else {
        $cifrados = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014, 0x009E, 0x009F, 0x0033, 0x0039, 0x009C, 0x009D, 0x002F, 0x0035, 0x000A];
        $e .= $ext(11, "\x01\x00") . $ext(0xFF01, "\x00");
    }
    $cifrados = pack('n*', ...$cifrados);
    $cuerpo = pack('n', min($version, 0x0303)) . random_bytes(32) . "\x20" . random_bytes(32)
        . pack('n', strlen($cifrados)) . $cifrados . "\x01\x00" . pack('n', strlen($e)) . $e;
    $hola = "\x01" . substr(pack('N', strlen($cuerpo)), 1) . $cuerpo;

    $hasta = microtime(true) + $espera;                         // limite para toda la sonda, no para cada lectura
    $s = @stream_socket_client('tcp://' . direccion($ip, $puerto), $n, $m, $espera);
    if (!$s) return null;
    @fwrite($s, "\x16\x03\x01" . pack('n', strlen($hola)) . $hola);
    for ($v = 0; $v < 3; $v++) {
        $cab = leer_bytes($s, 5, $hasta);
        if (strlen($cab) < 5) {
            $lento = stream_get_meta_data($s)['timed_out'] || microtime(true) >= $hasta;
            fclose($s);
            return $lento ? null : false;                       // cerrar la conexion equivale a rechazar
        }
        $largo = unpack('n', substr($cab, 3, 2))[1];
        $r = leer_bytes($s, $largo, $hasta);
        if (strlen($r) < $largo) { fclose($s); return null; }   // respuesta a medias: no se puede saber
        if ($cab[0] === "\x15" && strlen($r) === 2 && $r[0] === "\x01") continue; // aviso leve: seguir leyendo
        break;
    }
    fclose($s);
    if ($cab[0] === "\x15") return false;
    if ($cab[0] !== "\x16" || strlen($r) < 42 || $r[0] !== "\x02") return null;
    if ($version < 0x0304) return unpack('n', substr($r, 4, 2))[1] === $version;

    $i = 38 + 1 + ord($r[38]) + 3;
    if (strlen($r) < $i + 2) return false;
    $fin = min(strlen($r), $i + 2 + unpack('n', substr($r, $i, 2))[1]);
    $i += 2; $es13 = false; $g = null;
    while ($i + 4 <= $fin) {
        [, $t, $l] = unpack('n2', substr($r, $i, 4));
        if ($t === 43) $es13 = substr($r, $i + 4, 2) === "\x03\x04";
        if ($t === 51 && $l >= 2) $g = unpack('n', substr($r, $i + 4, 2))[1];
        $i += 4 + $l;
    }
    return $grupo ? $es13 && $g === $grupo : $es13;
}

/* ---------- Informe ---------- */

/** Dias de margen a partir de los que conviene preocuparse: proporcional a la duracion. */
function margen_aviso(int $duracion): int { return min(30, max(2, (int)floor($duracion * 0.25))); }

function dias(int $n): string { return $n === 1 ? '1 día' : "$n días"; }

/** Datos en bruto. No decide nada sobre redes internas: eso lo hace comprobar(). */
function analizar(string $host, string $ip, int $puerto = 443, ?callable $traer = null): array {
    $limite = microtime(true) + 30;
    $espera = fn() => max(0.0, min(5.0, $limite - microtime(true)));
    [$cadena, $err] = conectar_tls($host, $ip, $puerto, false, 7);
    if (!$cadena) {
        $abierto = @stream_socket_client('tcp://' . direccion($ip, $puerto), $n, $m, 4);
        if ($abierto) fclose($abierto);
        return ['error' => $abierto
            ? 'El servidor responde, pero no completa una conexión segura. Puede que no tenga certificado instalado.'
            : 'El servidor no responde en el puerto 443. Puede que la web no tenga HTTPS, esté caída o bloquee la comprobación.'];
    }
    $p = openssl_x509_parse($cadena[0]);
    if (!$p) return ['error' => 'El servidor ha enviado un certificado que no se puede leer.'];

    $confia = null;
    for ($i = 0; $i < 2 && $confia === null; $i++) {            // si la red falla, un segundo intento
        [$valida, $err] = conectar_tls($host, $ip, $puerto, true, $espera());
        $confia = $valida ? true : (str_contains($err, 'certificate verify failed') ? false : null);
    }

    $autofirmado = $p['subject'] == $p['issuer'];
    $p256 = $confia === false ? [] : autoridades_p256($cadena);
    [$tipo, $bits] = clave($cadena[0]);

    // Muchos servidores tienen dos certificados y entregan uno u otro segun el visitante.
    $otro = null;
    $par = ['RSA' => 'ECDSA', 'ECDSA' => 'RSA'][$tipo] ?? null;
    if ($par) {
        [$c2] = conectar_tls($host, $ip, $puerto, false, $espera(), $par);
        if ($c2 && clave($c2[0])[0] === $par && ($p2 = openssl_x509_parse($c2[0])))
            $otro = ['tipo' => $par, 'desde' => $p2['validFrom_time_t'], 'hasta' => $p2['validTo_time_t'],
                'emisor' => nombre($p2['issuer']), 'coincide' => nombre_coincide($host, $p2), 'p256' => autoridades_p256($c2)];
        if ($otro && $otro['hasta'] > time()) $otro['revocacion'] = revocacion($c2, $limite, $traer);
    }

    $sonda = fn(int $v, ?int $g = null) => sonda($host, $ip, $puerto, $v, $g, $espera()) ?? sonda($host, $ip, $puerto, $v, $g, $espera());
    $versiones = ['tls13' => $sonda(0x0304), 'tls12' => $sonda(0x0303), 'tls11' => $sonda(0x0302), 'tls10' => $sonda(0x0301), 'pq' => $sonda(0x0304, 0x11EC)];
    $revocacion = $confia && $p['validTo_time_t'] > time() ? revocacion($cadena, $limite, $traer) : null;
    return [
        'dominio' => $host, 'momento' => time(),
        'desde' => $p['validFrom_time_t'], 'hasta' => $p['validTo_time_t'],
        'emisor' => nombre($p['issuer']), 'autofirmado' => $autofirmado, 'enviados' => count($cadena),
        'coincide' => nombre_coincide($host, $p), 'confia' => $confia,
        'nombres' => array_slice(array_map(fn($x) => trim(str_replace('DNS:', '', $x)), explode(',', $p['extensions']['subjectAltName'] ?? '')), 0, 12),
        'clave' => trim("$tipo $bits"), 'clave_debil' => $tipo === 'RSA' && $bits < 2048,
        'firma' => $p['signatureTypeSN'] ?? '', 'p256' => $p256, 'tipo' => $tipo, 'otro' => $otro,
        'revocacion' => $revocacion,
    ] + $versiones;
}

function nombre(array $n): string {
    foreach (['CN', 'O', 'OU'] as $c) if (!empty($n[$c])) {
        $v = is_array($n[$c]) ? $n[$c][0] : $n[$c];
        return $c === 'CN' && !empty($n['O']) ? $v . ' (' . (is_array($n['O']) ? $n['O'][0] : $n['O']) . ')' : $v;
    }
    return 'desconocido';
}

/** Convierte los datos en puntos: [titulo, estado, explicacion, peticion al proveedor]. */
function interpretar(array $r, ?int $ahora = null, int $corte = P256_CORTE): array {
    $ahora ??= time();
    $quedan = (int)floor(($r['hasta'] - $ahora) / 86400);
    $dura = (int)round(($r['hasta'] - $r['desde']) / 86400);
    $f = gmdate('d/m/Y', $r['hasta']);
    $p = [];

    if ($r['hasta'] < $ahora) $p[] = ['Caducidad', 'mal', "Caducó el $f. Los navegadores muestran una advertencia a quien entra.", "Renovar el certificado, caducado el $f, y revisar por qué falló la renovación."];
    elseif ($r['desde'] > $ahora) $p[] = ['Caducidad', 'mal', 'Todavía no ha empezado a ser válido.', 'Revisar la fecha del servidor y la de inicio del certificado.'];
    elseif ($quedan <= margen_aviso($dura)) $p[] = ['Caducidad', 'ojo', ($quedan < 1 ? 'Caduca en menos de un día' : 'Caduca en ' . dias($quedan)) . ", el $f. A estas alturas ya debería haberse renovado.", "Renovar el certificado antes del $f y comprobar que la renovación automática funciona."];
    else $p[] = ['Caducidad', 'bien', 'Quedan ' . dias($quedan) . ". Caduca el $f.", null];

    $p[] = $r['coincide']
        ? ['Nombre', 'bien', "El certificado se emitió para {$r['dominio']}.", null]
        : ['Nombre', 'mal', "El certificado no incluye {$r['dominio']}, sino " . (implode(', ', array_slice(array_filter($r['nombres']), 0, 3)) ?: 'ningún dominio') . '.', "Emitir un certificado que incluya {$r['dominio']}."];

    if ($r['autofirmado']) $p[] = ['Confianza', 'mal', 'Está firmado por el propio servidor, no por una autoridad reconocida.', 'Sustituir el certificado autofirmado por uno de una autoridad pública, por ejemplo Let’s Encrypt.'];
    elseif ($r['confia'] === true) $p[] = ['Confianza', 'bien', "Lo firma una autoridad reconocida: {$r['emisor']}.", null];
    elseif ($r['hasta'] < $ahora) $p[] = ['Confianza', 'dato', 'No se puede valorar mientras el certificado esté caducado.', null];
    elseif ($r['confia'] === null) $p[] = ['Confianza', 'dato', 'No se ha podido comprobar esta vez. Inténtalo de nuevo en unos minutos.', null];
    elseif ($r['enviados'] < 2) $p[] = ['Confianza', 'mal', 'La cadena está incompleta: el servidor no envía el certificado intermedio. Falla en algunos móviles y aplicaciones.', 'Instalar la cadena completa (fullchain), con el certificado intermedio.'];
    else $p[] = ['Confianza', 'mal', "No llega a una autoridad reconocida. Emisor: {$r['emisor']}.", 'Instalar un certificado de una autoridad pública, con su cadena completa.'];

    $rev = $r['revocacion'] ?? null;
    if ($rev) $p[] = match ($rev['estado']) {
        'revocado' => ['Revocación', 'mal', 'La autoridad lo revocó el ' . gmdate('d/m/Y', $rev['fecha']) . '. Aunque no haya caducado, ya no debe usarse.', 'Sustituir el certificado, revocado el ' . gmdate('d/m/Y', $rev['fecha']) . ', generando una clave nueva, y averiguar por qué se revocó.'],
        'vigente' => ['Revocación', 'bien', 'La autoridad que lo emitió no lo ha revocado.', null],
        'sin_datos' => ['Revocación', 'dato', 'El certificado no indica dónde consultarlo. Es normal en los que duran pocos días.', null],
        default => ['Revocación', 'dato', 'No se ha podido consultar a la autoridad esta vez. Inténtalo de nuevo en unos minutos.', null],
    };

    $otro = $r['otro'] ?? null;
    if ($otro) {
        $q = (int)floor(($otro['hasta'] - $ahora) / 86400);
        $fo = gmdate('d/m/Y', $otro['hasta']);
        $t = "Segundo certificado ({$otro['tipo']})";
        $dos = "El servidor tiene dos certificados y entrega uno u otro según el visitante.";
        if ($otro['hasta'] < $ahora) $p[] = [$t, 'mal', "$dos Este caducó el $fo.", "Renovar también el certificado {$otro['tipo']}, caducado el $fo."];
        elseif (($otro['revocacion']['estado'] ?? '') === 'revocado') $p[] = [$t, 'mal', "$dos Este está revocado.", "Sustituir también el certificado {$otro['tipo']}, que está revocado."];
        elseif (!$otro['coincide']) $p[] = [$t, 'mal', "$dos Este no incluye {$r['dominio']}.", "Emitir el certificado {$otro['tipo']} para {$r['dominio']}."];
        elseif ($q <= margen_aviso((int)round(($otro['hasta'] - $otro['desde']) / 86400))) $p[] = [$t, 'ojo', "$dos Este caduca el $fo y ya debería haberse renovado.", "Renovar también el certificado {$otro['tipo']} antes del $fo."];
        else $p[] = [$t, 'bien', "$dos Este caduca el $fo.", null];
    }

    // Se valora el certificado afectado que caduque mas tarde: es el que llegaria al corte de Chrome.
    $afectados = array_filter([$r['p256'] ? $r : null, $otro && $otro['p256'] ? $otro : null]);
    if ($afectados) {
        $hasta = max(array_column($afectados, 'hasta'));
        $ca = implode(', ', array_unique(array_merge(...array_column($afectados, 'p256'))));
        $pide = "Obtener un certificado cuya cadena no use una autoridad con clave ECDSA P-256 (ahora: $ca).";
        if ($ahora >= $corte) $p[] = ['Chrome y las claves P-256', 'mal', "Chrome bloquea desde el 15/03/2027 las cadenas como esta, que pasan por $ca.", $pide];
        elseif ($hasta >= $corte) $p[] = ['Chrome y las claves P-256', 'ojo', "Chrome dejará de aceptar este certificado el 15/03/2027, antes de que caduque, porque su cadena pasa por $ca.", $pide];
        else $p[] = ['Chrome y las claves P-256', 'dato', "Este certificado caduca antes del cambio de Chrome del 15/03/2027. Al renovarlo, comprueba que ya no pasa por $ca.", null];
    } elseif ($r['confia'] === true) $p[] = ['Chrome y las claves P-256', 'bien', 'No le afecta el bloqueo que Chrome ' . ($ahora < $corte ? 'aplicará el' : 'aplica desde el') . ' 15/03/2027.', null];

    if ($r['clave_debil'] || preg_match('~sha1|md5~i', $r['firma'])) $p[] = ['Clave y firma', 'mal', "Usa criptografía obsoleta: {$r['clave']}, {$r['firma']}.", 'Emitir un certificado nuevo con clave RSA de 2048 bits o más, o ECDSA, y firma SHA-256.'];

    $viejas = array_keys(array_filter(['TLS 1.0' => $r['tls10'], 'TLS 1.1' => $r['tls11']]));
    $dudas = array_keys(array_filter(['TLS 1.0' => $r['tls10'], 'TLS 1.1' => $r['tls11']], 'is_null'));
    $nota = $dudas ? ' No se ha podido comprobar ' . implode(' ni ', $dudas) . '.' : '';
    if ($viejas) $p[] = ['Versiones de TLS', 'ojo', 'Acepta ' . implode(' y ', $viejas) . (count($viejas) > 1 ? ', retiradas por inseguras.' : ', retirada por insegura.') . $nota, 'Desactivar ' . implode(' y ', $viejas) . ' y dejar solo TLS 1.2 y TLS 1.3.'];
    elseif ($nota && ($r['tls13'] || $r['tls12'])) $p[] = ['Versiones de TLS', 'dato', 'Usa TLS ' . ($r['tls13'] ? '1.3' : '1.2') . ".$nota", null];
    elseif ($r['tls13']) $p[] = ['Versiones de TLS', 'bien', 'Usa TLS 1.3, la más reciente, y rechaza las antiguas.', null];
    elseif ($r['tls12']) $p[] = ['Versiones de TLS', 'dato', 'Usa TLS 1.2. Es segura, pero conviene activar también TLS 1.3.', null];
    else $p[] = ['Versiones de TLS', 'dato', 'No se han podido determinar.', null];

    $p[] = match (true) {
        $r['pq'] === true => ['Cifrado post-cuántico', 'bien', 'Preparado: protege el tráfico de hoy frente a ordenadores cuánticos futuros.', null],
        $r['pq'] === false => ['Cifrado post-cuántico', 'dato', 'Todavía no lo admite. No es un fallo, pero conviene planificarlo.', null],
        default => ['Cifrado post-cuántico', 'dato', 'No se ha podido determinar.', null],
    };
    return $p;
}

function comprobar(string $host): array {
    [$ip, $e] = resolver($host);
    return $e ? ['error' => $e] : analizar($host, $ip);
}
