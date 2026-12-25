# Manifiesto SHA-256 y verificación offline

`manifest` recorre un directorio de reportes o evidencia y escribe un JSON
canónico con hashes SHA-256 ordenados. `verify` compara ese manifiesto con los
archivos en disco. Ninguno de los dos comandos usa red, secretos ni el reloj
del sistema: `fecha` y `seed` solo aparecen si se fijan en la invocación.

Desde la raíz, en Linux:

```sh
work=$(mktemp -d)
cp -a fixtures/manifest_sample "$work/bundle"
python -m verifaudit manifest "$work/bundle" --out "$work/bundle/manifest.json" \
  --fecha 2026-12-25 --seed demo
python -m verifaudit verify "$work/bundle" --format json
python -m verifaudit verify "$work/bundle" --format md
python -m verifaudit verify "$work/bundle" --format html > "$work/verify.html"
```

La primera orden imprime el manifiesto canónico. `verify` devuelve 0 si cada
archivo listado coincide, 1 si hay un archivo alterado, faltante o inesperado,
y 2 si la entrada es inválida (ruta con `..`, enlace simbólico, manifiesto
ilegible o hash mal formado).

## Contrato

- Esquema del manifiesto: `verifaudit-manifest/v1`, `version` 1, `algorithm`
  `sha256`. Cada fila tiene `path` POSIX relativo, `bytes` y `sha256`.
- El JSON usa claves ordenadas, separadores compactos y un salto de línea
  final. El mismo árbol produce los mismos bytes.
- El recorrido no sigue enlaces simbólicos, ni en la raíz, ni en ancestros, ni
  dentro del árbol. Tampoco acepta `..`.
- Si el manifiesto vive dentro del directorio, se excluye del conjunto
  hasheado y no debe listarse a sí mismo. El nombre por defecto de `verify` es
  `manifest.json`.
- Límites: 4096 archivos, 8192 entradas, 8 MiB por archivo, 64 MiB en total,
  1 MiB para el manifiesto.

## Escritura segura

Usá `--out` con un nombre nuevo. La redirección `> archivo` del shell puede
truncar el destino antes de iniciar VerifAudit. Para conservar una versión
anterior, elegí otro destino fuera del árbol y pasalo a `verify --manifest`.

- El generador mide el JSON canónico completo, incluido el salto de línea
  final, antes de escribir o imprimir. Acepta hasta 1.048.576 bytes inclusive.
  Si el destino es interno, reserva una de las 8192 entradas para él.
- Un archivo regular con un solo enlace y contenido idéntico permite repetir
  el comando sin reescribirlo. Se rechazan otros contenidos, enlaces duros
  adicionales, enlaces simbólicos y destinos especiales.
- En Linux se escribe un archivo anónimo privado (`O_TMPFILE`, modo `0600`),
  se sincroniza con `fsync` y se enlaza desde `/proc/self/fd` al directorio
  abierto. Si el nombre ya está ocupado al enlazar, el sistema rechaza la
  operación. El comando requiere que el sistema de archivos admita este
  mecanismo para crear un destino nuevo.
- Ante un rechazo de tamaño o destino, `manifest` devuelve 2 con un mensaje
  en stderr y sin JSON en stdout. Mantené estable el árbol mientras se genera
  y verifica el manifiesto. La publicación atómica protege el archivo de
  salida, pero el recorrido no crea una instantánea del árbol.

## Informe de verificación

Esquema `verifaudit-verify/v1`. Incluye `ok`, `status` (`valid` o `tampered`),
`manifest_sha256`, conteos y hallazgos ordenados por `kind` y `path`.
`--format json` es el valor por defecto; `md` escapa celdas de tabla; `html`
es un documento local con CSS embebido, sin scripts ni URLs externas.

Los hallazgos no incluyen rutas absolutas del anfitrión. Un manifiesto válido
no autentica al productor ni demuestra que el informe de auditoría sea
correcto: solo comprueba integridad de bytes respecto del manifiesto.
