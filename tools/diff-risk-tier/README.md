# Nivel de revisión sugerido por rutas

`python tools/diff-risk-tier/tier.py tools/diff-risk-tier/fixtures/mixed.txt`

Lee una lista UTF-8 local de rutas POSIX relativas, una por línea, por
ejemplo el listado sin comillas de `git diff --name-only`. No ejecuta git.
Acepta LF o CRLF, espacios internos y una última línea sin salto. No acepta
rutas absolutas, vacías, con componentes . o .., comillas de escape de Git
ni barras invertidas. Límite de 256 KiB y 5.000 líneas; se exige archivo
regular, sin seguir un enlace final. Cuenta rutas únicas, en orden estable.

- **Alto:** workflows, lockfiles de dependencias, Dockerfiles y palabras
  de autenticación, credenciales, cobros, despliegue o migraciones. Se
  consideran palabras separadas por puntuación; `tests/test_auth.py` es alto.
- **Medio:** rutas de código (src/lib/crates, o extensiones
  .py/.ts/.rs/.js/.mjs) y rutas sin regla específica.
- **Bajo:** Markdown, docs, fixtures y tests que no encajen arriba. Un test
  .py común es medio por la prioridad de reglas de código.

Una ruta toma su regla más alta y el resultado toma el máximo entre rutas.
JSON: `tier`, conteos, lista de rutas, nivel y regla aplicada.
Código 0 bajo, 1 medio/alto, 2 inválido sin salida parcial, 3 archivo vacío.
No mira el contenido del diff, no certifica seguridad ni decide aprobación.

Pruebas offline: `python -m unittest discover -s tools/diff-risk-tier -p 'test_*.py' -v`.

Agregá `--formato md` antes o después del archivo para ver una tabla Markdown; el formato predeterminado e INVALID siguen en JSON y no se puede repetir la opción.

Usá `--help` o `-h` como único argumento para obtener `{"status":"HELP"}` en JSON, con código 0.
