<?php
$c = require __DIR__ . '/inc/config.php';
require __DIR__ . '/inc/vista.php';
$correo = '<a href="mailto:' . h($c['contacto']) . '">' . h($c['contacto']) . '</a>';
cabecera($c, "Aviso legal y privacidad de {$c['nombre']}"); ?>
<main class="texto">
<h1>Aviso legal y privacidad</h1>
<p><em>Última actualización: 29 de diciembre de 2026</em></p>

<h2>Titular y contacto</h2>
<p><?= h($c['nombre']) ?> es una herramienta gratuita de <a href="<?= h($c['blog']) ?>">Securizando</a>, un proyecto personal y divulgativo de <?= h($c['autor']) ?>.<br>Contacto: <?= $correo ?></p>

<h2>Resultados y responsabilidad</h2>
<p>Los resultados son informativos, reflejan lo que respondía la web en el momento de la comprobación y no constituyen asesoramiento profesional ni sustituyen una auditoría. Pueden contener errores. No respondo del contenido de webs externas enlazadas.</p>
<p>La herramienta solo consulta información que cualquier web ofrece a quien se conecta a ella. No la uses para molestar a terceros.</p>
<p>Las opiniones son personales y no representan a las organizaciones en las que trabajo, colaboro o he colaborado.</p>

<h2>Propiedad intelectual</h2>
<p>Salvo indicación contraria, los textos propios se publican bajo licencia <a href="https://creativecommons.org/licenses/by-nd/4.0/deed.es">CC BY-ND 4.0</a><?php if ($c['codigo']) echo ' y el <a href="' . h($c['codigo']) . '">código</a>, bajo licencia MIT'; ?>. Las imágenes, marcas y materiales de terceros pertenecen a sus titulares. Se usan la tipografía Open Sans (licencia SIL OFL) y la lista de autoridades de confianza de Mozilla (licencia MPL 2.0).</p>

<h2>Privacidad</h2>
<p><strong>Responsable:</strong> <?= h($c['autor']) ?> (<?= $correo ?>).</p>
<table>
<thead><tr><th scope="col">Tratamiento</th><th scope="col">Datos</th><th scope="col">Base jurídica</th><th scope="col">Conservación</th></tr></thead>
<tbody>
<?php foreach ([
    ['Comprobaciones', 'Dominio consultado y resultado, sin vincularlos a quien consulta', 'Interés legítimo en prestar el servicio sin repetir conexiones', 'Se reutilizan 5 minutos y se borran periódicamente a partir de las 48 horas'],
    ['Límite de uso', 'Hora de cada consulta y un código derivado de la IP con una clave que cambia a diario. La IP no se guarda en este registro', 'Interés legítimo en evitar abusos', '48 horas; el registro se limpia periódicamente'],
    ['Registros del servidor', 'IP y datos técnicos de cada visita', 'Interés legítimo en la seguridad y el funcionamiento del servicio', '90 días'],
    ['Contacto', 'Los datos que incluyas si me escribes un correo', 'Consentimiento', 'Un año desde la última comunicación'],
    ['Copias de seguridad', 'Copia del alojamiento, que puede incluir los datos anteriores', 'Interés legítimo en garantizar la continuidad del servicio', '4 semanas en Neodigit'],
] as [$t, $d, $b, $k]) echo '<tr><th scope="row">' . h($t) . '</th><td data-t="Datos">' . h($d) . '</td><td data-t="Base jurídica">' . h($b) . '</td><td data-t="Conservación">' . h($k) . "</td></tr>\n"; ?>
</tbody>
</table>
<p>No necesitas registrarte ni dar tus datos para usar la herramienta. La web que compruebas recibe la conexión desde el servidor de <?= h($c['nombre']) ?>, no desde tu dispositivo, así que no ve tu IP. Lo mismo ocurre con la autoridad que emitió el certificado, a la que se consulta si lo ha revocado.</p>
<p><strong>Destinatarios:</strong> <a href="https://neodigit.net/">Neodigit</a>, como proveedor de alojamiento y correo electrónico, y los proveedores técnicos necesarios para prestar el servicio. No vendo tus datos.</p>
<p><strong>Transferencias internacionales:</strong> no las hago con los datos de esta herramienta.</p>
<p><strong>Derechos:</strong> puedes solicitar acceso, rectificación, supresión, oposición, limitación y portabilidad, y retirar tu consentimiento, escribiendo a <?= $correo ?>. También puedes reclamar ante la <a href="https://www.aepd.es">AEPD</a>.</p>

<h2>Cookies</h2>
<p>Esta herramienta no instala ninguna cookie, ni propia ni de terceros, y no utiliza analítica, publicidad ni seguimiento.</p>
<p>El blog tiene su propio <a href="https://securizando.com/legal/">aviso legal y privacidad</a>.</p>
</main>
<?php pie($c);
