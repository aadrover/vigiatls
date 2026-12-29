<?php
$c = require __DIR__ . '/inc/config.php';
require __DIR__ . '/inc/vista.php';
cabecera($c, "Cómo está hecho {$c['nombre']}"); ?>
<main class="texto">
<h1>Cómo está hecho</h1>
<p>Una herramienta que se conecta a donde le digan es un blanco fácil para el abuso. Estas son las decisiones que la protegen, y lo que no hace.</p>
<h2>No sirve para mirar dentro de una red</h2>
<p>Antes de conectar se resuelve el dominio y se rechaza si alguna de sus direcciones es interna o reservada. Todas las conexiones usan esa misma dirección, para que nadie pueda cambiar el DNS a mitad de la comprobación. Para analizar la web solo se usa el puerto 443.</p>
<h2>No sirve para molestar a terceros</h2>
<p>Hay un límite por visitante y otro global. El resultado de cada dominio se reutiliza durante cinco minutos, así que repetir la consulta no genera más tráfico.</p>
<h2>Detecta lo que el servidor no sabe hablar</h2>
<p>Para saber si una web acepta TLS 1.0 o cifrado post-cuántico no se depende de la biblioteca instalada. Se construye el primer mensaje de la conexión ofreciendo una sola opción y se observa si la web la acepta.</p>
<h2>Mira los dos certificados, si los hay</h2>
<p>Muchos servidores tienen uno RSA y otro ECDSA, y entregan el que mejor le va a cada visitante. Se piden ambos por separado, porque el caducado o el afectado por el bloqueo de Chrome puede ser justo el que no se ve.</p>
<h2>Pregunta a la autoridad, pero no se fía de cualquiera</h2>
<p>Para saber si un certificado está revocado se descarga la lista de la autoridad que lo emitió o, si no la hay, se le pregunta por OCSP. Esa dirección la escribe el propio certificado, así que un atacante podría intentar que el servidor visite otra cosa. Por eso solo se consulta si la cadena es de confianza, a direcciones públicas y sin seguir redirecciones. La respuesta viaja sin cifrar y solo se acepta si está firmada y vigente.</p>
<h2>El aviso de caducidad es proporcional</h2>
<p>Quince días son poco margen para un certificado de 200 días y demasiado para uno de 45. El aviso salta cuando queda menos de una cuarta parte de su vida, con un máximo de 30 días.</p>
<h2>La página no confía en nadie</h2>
<p>No hay JavaScript, cookies, tipografías externas ni analítica. La política de contenido lo impide aunque algo se colara.</p>
<h2>Lo que no comprueba</h2>
<p>No busca vulnerabilidades ni revisa el resto de la web. La cadena analizada es la que envía el servidor, y un navegador puede encontrar otra alternativa. Si la web usa una red de distribución, se analiza esa red y no el servidor de origen.</p>
<?php if ($c['codigo']) { ?>
<h2>Puedes comprobarlo</h2>
<p>El <a href="<?= h($c['codigo']) ?>">código está en GitHub</a>, con las pruebas que simulan certificados caducados, incompletos o revocados, respuestas falsificadas e intentos de llegar a redes internas.</p>
<?php } ?>
</main>
<?php pie($c);
