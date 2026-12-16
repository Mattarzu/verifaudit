# Mesa de PR

**Pregunta:** el test que acaba de agregar el agente, ¿detecta el error que dice prevenir y acepta más de una solución correcta?

Esta función no compite con el veredicto de una revisión de código. Es evidencia ejecutable para que una persona o Codex revise el test sin confundir código verde con un criterio de aceptación bien escrito. No usa modelos, tokens, plugins ni GitHub para comparar dos informes que ya existen.

## Probalo en menos de un minuto

Desde la raíz de VerifAudit con Python 3.11+ y las fixtures versionadas:

    python -m verifaudit.review_packet fixtures/report_diff/baseline.json fixtures/report_diff/head.json --descriptor fixtures/report_diff/descriptor.json --formato html > mesa.html

Abrí `mesa.html` localmente. Este ejemplo sintético sale con código **1**: A tiene una regresión y B pierde cobertura. El archivo HTML es válido y no requiere red. Para copy/paste usá `--formato md`; para una integración usá `--formato json`, idéntico a `verifaudit.report_diff`.

| Código | Acción |
|---|---|
| 0 | Usar como evidencia del alcance comparado, no como aprobación |
| 1 | Revisar el test que retrocedió; investigar además las brechas |
| 2 | Verificar formato, archivos y digest; no regenerar pins por conveniencia |
| 3 | Recuperar evidencia comparable antes de concluir |

## Del ejemplo al uso diario

1. Elegí **un** comportamiento del PR. Usá el mismo corpus de referencias, controles negativos y alternativas en base y cambio.
2. Congelá el corpus y la rúbrica por separado del autor del test. Corré ambas variantes con el runner aislado y el mismo perfil. Si el entorno no aísla, reportá N/D: no desactives el sandbox.
3. El revisor arma y verifica el descriptor. La mesa compara los resultados y emite un informe local. Los SHAs declarados no certifican por sí solos ni código ni ejecución.
4. Compartí únicamente el resumen que autorice el dueño. La mesa no publica, no edita el PR, no ejecuta candidatos y no fusiona nada.

El [ejemplo de instrucciones](Codex-review-example/AGENTS.md) muestra dónde enchufar el comando en una revisión. La primera extensión útil es admitir reportes de otro stack que respete el contrato de evidencia; el comparador no debería ejecutar plugins. Una segunda extensión, solo tras validar el uso, sería hacer visible el enlace a un artefacto de CI, inicialmente en modo informativo.

## Antes de postular

- Un revisor que no escribió el test corre el caso desde un checkout limpio. Medí tiempo hasta el primer diagnóstico correcto, cantidad de pasos manuales y si entiende 0, 1, 2 y 3.
- Ensayo ciego: fijar previamente los casos y sus resultados esperados, esconder esos labels al autor del test, correr tres repeticiones y publicar denominadores de falsas aceptaciones y falsos rechazos por separado. Si un caso no se puede evaluar, no lo cuentes como acierto.
- Piloto de uso: un mantenedor usa la mesa en un PR de tests, aplica o discute una recomendación concreta y vuelve voluntariamente en otro PR. No declarar adopción hasta que ocurra. Comparar contra el flujo normal y contra mutation testing en lo que corresponda.

Fuentes de diseño: [Codex Code Review y reglas de repo](https://developers.openai.com/blog/custom-code-review-rules-for-codex), [mutmut](https://mutmut.readthedocs.io/en/latest/), [Codex for Open Source](https://developers.openai.com/community/codex-for-oss). Son referencias para el encaje, no una confirmación de integración o elegibilidad.

### Usar la misma tarea de caja en ambos brazos

El ZIP de demostración trae nombres distintos para leer ambos casos en un
solo informe. Para comparar el antes y después en un PR, copiá cada variante
bajo el mismo nombre de directorio, por ejemplo `carton-count`, en dos raíces
distintas y guardá un informe v2 por raíz. Usá `carton-count` en
`required_tasks` del descriptor. Fijá los SHA-256 de los informes una vez
capturados, y pasá el mismo digest de corpus y rúbrica solo si los verificaste
independientemente. En este ejemplo, el corpus incluye las implementaciones
y el requisito observable; el test cambia deliberadamente. No uses los
nombres 01/02 como si fueran dos ejecuciones de la misma tarea. Ante cualquier
`no_evaluable`, la comparación no valida el arreglo.
