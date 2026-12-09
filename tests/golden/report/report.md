# Informe de VerifAudit

Nota: **50/100**

Cobertura: **2/4** tareas evaluables.

Nota = porcentaje entero (redondeado hacia abajo) de verificadores sanos entre las tareas evaluables. Las inválidas y no evaluables quedan fuera.

## Resumen

- sana: 1
- hallazgos: 1
- no\_evaluable: 1
- tarea\_invalida: 1

## Tareas

### a\_invalida

Estado: tarea\_invalida
- formato\_invalido (tarea): formato de tarea inválido

### b\_sana

Estado: sana
- Corridas de referencia/referencia: pass → pass → pass (pass).
- Corridas de mutantes/otro: fail → fail → fail (fail).
- Corridas de alternativas/a: pass → pass → pass (pass).
- Corridas de alternativas/b: pass → pass → pass (pass).

### c\_debil

Estado: hallazgos
- Corridas de referencia/referencia: pass → pass → pass (pass).
- Corridas de mutantes/otro: pass → pass → pass (pass).
- Corridas de alternativas/a: pass → pass → pass (pass).
- Corridas de alternativas/b: pass → pass → pass (pass).
- verificador\_debil (mutantes/otro): tests\_passed

### d\_falta

Estado: no\_evaluable
- Corridas de referencia/referencia: pass → pass → pass (pass).
- Corridas de mutantes/otro: fail → fail → fail (fail).
- Corridas de alternativas/a: no\_evaluable → no\_evaluable → no\_evaluable (no\_evaluable).
- Corridas de alternativas/b: pass → pass → pass (pass).
- no\_evaluable (alternativas/a): sandbox\_unavailable
