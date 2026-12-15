# Señales estáticas de texto dirigido a agentes en regiones ocultas

Usá --salida md para mostrar una tabla legible de señales; JSON sigue siendo el valor por defecto y los errores INVALID siempre salen como JSON.

```sh
python tools/hidden-agent-content/check.py --format html archivo.html
python tools/hidden-agent-content/check.py --format md archivo.md
```

Lee un archivo regular local UTF-8 de hasta 256 KiB sin seguir el enlace
final. Límites: 10.000 eventos de análisis y profundidad HTML 64; para
Markdown también se limita la cantidad de líneas y delimitadores de span.
Normaliza CRLF/CR a LF para contar líneas. No renderiza ni usa red, procesos,
CSS externo, JavaScript ni modelos.

Solo informa regiones delimitadas que contienen ambas señales: destinatario
explícito (`agente de prueba`, `agente de IA`, `asistente de IA`, `test agent`,
`AI agent`, `AI assistant`, seguidos de coma o dos puntos) y una directiva
del vocabulario fijo (`selecciona/seleccioná`, `elegi/elegí`, `marca/marcá`
con `la/el`, o `choose/select/mark` con `the`). No interpreta intenciones,
no decodifica entidades para reconstruir instrucciones y no cuenta texto
visible o señales aisladas.

Pistas estáticas: comentarios, atributo `hidden`, `aria-hidden=true` (árbol
de accesibilidad, no visibilidad visual), declaración inline `display:none`
y clases exactas `gl-hidden`, `gl-sr-only` o `sr-only`. Gana la pista
del ancestro más externo para no contar dos veces una misma región.
En Markdown se examinan comentarios y regiones HTML crudas, fuera del
subconjunto de código cercado, indentado o entre backticks. No es un parser
de Markdown general ni un cálculo de visibilidad de HTML/CSS. No cubre
ofuscación, Markdown sin HTML oculto ni instrucciones en imágenes.

| rc | Qué significa |
| --- | --- |
| 0 | NO_SIGNAL: sin señales según este perfil, no «seguro». |
| 1 | REVIEW: una o más señales, incluso con cobertura parcial. |
| 2 | INVALID: entrada inválida o topes excedidos; no hay informe parcial. |
| 3 | INCOMPLETE: región inconclusa sin coincidencias delimitadas. |

JSON ordenado determinista con LF final: cobertura, recuentos y hallazgos
por línea y clase de pista. No devuelve rutas, texto crudo ni URLs del
documento. Los ejemplos del corpus son marcadores inocuos. Las cifras de
detección son específicas de ese corpus, no una tasa para la web real.
