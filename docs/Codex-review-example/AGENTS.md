# Revisar cambios de tests con VerifAudit

Ejemplo opt-in para adaptar a un repositorio. No instala nada ni concede permisos.

- Usá este flujo al revisar un PR que cambia tests o el criterio de aceptación de una regla. No corras binarios ni código no confiable fuera del runner aislado de VerifAudit.
- Conservá el test anterior y el nuevo en dos worktrees del mismo proyecto. En el piloto, un revisor independiente arma un mismo corpus: una implementación de referencia, al menos una implementación con el bug (con contraejemplo verificable) y dos estrategias correctas. El autor del test no edita ese corpus ni los pins.
- El revisor guarda los dos informes v2 obtenidos con el mismo perfil y fija sus digests en un descriptor. No inventes SHAs ni vuelvas a anclar informes para corregir un fallo de integridad.
- Si ya disponés de los tres archivos autorizados, corré desde el checkout de VerifAudit:
  `python -m verifaudit.review_packet base.json cambio.json --descriptor pin.json --formato md`
- En el resumen de revisión separá regresiones (1), datos inválidos (2) y evidencia inconclusa (3). Si devuelve 0, escribí «sin regresión en las tareas comparables exigidas», nunca «aprobado». Si hay una solución válida rechazada, indicá el requisito observado que debe cubrir el test; no recomiendes abrir la aserción sin conservar el control negativo.
- Si solo hay tests verdes pero no hay corpus comparativo, decí «no medido». No mandes informes de clientes, no publiques comentarios y no hagas merge sin autorización.
