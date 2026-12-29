# Punto 20 — Auditoría del propio sistema

> Quién entró, qué consultó, qué cambió. Y que ese registro no se pueda alterar
> sin que se note.

## Lo que ya existe en el núcleo abierto

El hallazgo que define este trabajo: **la instrumentación ya está puesta y es
AGPL**. No hay que recorrer el código sembrando llamadas.

El crate `src/audit` (162 líneas, abierto) define el contrato:

```rust
pub trait AuditPublisher: Send + Sync + 'static {
    async fn publish(&self, request: IngestionRequest, pending: Pending)
        -> Result<IngestionResponse, anyhow::Error>;
    async fn wait_for_pending(&self) {}
}
pub fn set_audit_publisher(publisher: Arc<dyn AuditPublisher>) -> ...
pub async fn audit(message: auditor::AuditMessage)
pub async fn report_http(...)
pub async fn flush()
```

Y hay **24 puntos de llamada ya escritos** repartidos por el árbol: inicios de
sesión, métodos de autenticación, vinculaciones SSO, altas y bajas de usuarios,
cuentas de servicio, los errores de autenticación del router HTTP, las llamadas
de IA. Incluso existe `skips_audit()`, que decide qué rutas no merecen registro.

`CoreAuditPublisher` también está en abierto (`src/core/src/bootstrap.rs`).

Y hay más: **`src/config/src/meta/audit.rs` son otras 419 líneas abiertas** con
toda la semántica del dominio —`ObjectType`, `ChangeAction`, `AuditAs`,
`ActorKind`, `Channel`, `AuditCtx`, `AuditChange` y `route_change()`, que deduce
la acción a partir del método HTTP—.

Sumando: el contrato, los tipos de dominio, el publicador y los puntos de
llamada son abiertos. **Lo cerrado es solo la tubería**: cómo viaja el mensaje
desde la llamada hasta el flujo.

## Lo que falta, y es lo único que hay que escribir

El tipo del mensaje y la maquinaria de cola viven en el crate privado
`o2_enterprise::enterprise::common::auditor`, que en el repositorio público es
una cáscara vacía. Su superficie, deducida de los 24 usos:

| Símbolo | Usos | Qué es |
|---|---:|---|
| `AuditMessage` | 12 | el registro en sí |
| `Protocol` | 7 | HTTP, gRPC… |
| `AuditTarget` | 7 | sobre qué recurso se actuó |
| `publish_existing_audits` | 6 | vaciar lo pendiente al arrancar |
| `enqueue` | 5 | encolar sin bloquear la petición |
| `ResponseMeta` | 4 | código de estado, tamaño, duración |
| `capture_changes` | 3 | el antes y el después de un cambio |
| `AUDIT_STREAM` | 3 | nombre del flujo de destino |
| `redacted_state` | 1 | ocultar datos sensibles |
| `set_row_enricher` | 1 | enriquecer (GeoIP, por ejemplo) |
| `run_publisher` | 1 | tarea de fondo |
| `requeue_for` | 1 | reintento |

Doce símbolos. Un módulo de tamaño medio, no un subsistema.

## Estrategia de integración

El registro del publicador está tras `#[cfg(feature = "enterprise")]`. Activar
ese indicador entero es inviable: arrastraría los 6.785 puntos que esperan
funcionalidad cerrada.

La vía es un indicador propio, `logeagle`, y sustituir el `cfg` **solo en los
puntos de auditoría** por `any(feature = "enterprise", feature = "logeagle")`.
Son unos quince ficheros con uno o dos usos cada uno: ediciones de una línea,
localizadas y triviales de rehacer tras cada `git merge upstream/main`.

Todo lo demás vive en `src/logeagle/audit/`, fuera del núcleo. **Regla del
proyecto: cada línea tocada fuera de esa carpeta se paga en cada integración.**

## Lo que añadimos sobre lo que había

Tres cosas que el diseño original no trae y que son las que convierten un
registro en evidencia:

1. **Flujo separado con retención propia y sin borrado desde la interfaz.** Si
   el auditado puede borrar su rastro, no hay auditoría.
2. **Encadenamiento criptográfico por bloque.** Cada bloque lleva el resumen del
   anterior, de modo que alterar un registro antiguo rompe la cadena y se nota.
   Barato de hacer ahora; carísimo de añadir después.
3. **Registro de consultas, no solo de accesos.** Qué SQL se ejecutó, sobre qué
   rango temporal y cuántos registros devolvió. En un SIEM, *quién miró los
   datos* es tan auditable como quién los cambió.

## Firma: quién lo emitió

La cadena demuestra que nadie editó un registro. La firma demuestra algo
distinto y complementario: **que lo emitió este sistema**, y lo demuestra ante
un tercero que sólo tenga la clave pública.

Dos respaldos, con garantías deliberadamente distintas:

| | Clave extraíble | Verificable por terceros | Coste |
|---|---|---|---|
| **Fichero** (por omisión) | sí, es un fichero 0600 | no (MAC simétrico) | nulo |
| **Token PKCS#11** | **no, nunca sale del aparato** | sí | passthrough USB |

El token —YubiKey, Nitrokey, SmartCard-HSM— se configura por entorno:

    LOGEAGLE_PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
    LOGEAGLE_PKCS11_KEY_LABEL=logeagle-audit
    LOGEAGLE_PKCS11_PIN_FILE=/etc/logeagle/pkcs11.pin   # 0600, nunca en la configuración

y se compila con `--features pkcs11`, aparte para que el binario normal no
arrastre la dependencia.

**Tres decisiones que conviene no revertir sin pensarlo:**

1. **Si el token está declarado y falla, el arranque falla.** No se cae en
   silencio al respaldo de fichero: degradar la garantía sin avisar es peor que
   no firmar, porque deja creer que hay una protección que ya no existe.
2. **El respaldo de fichero declara que no sirve para terceros.** `clave_publica()`
   devuelve error explicando que hace falta un token, en vez de entregar algo que
   parezca verificable y no lo sea.
3. **Una clave existente nunca se sobrescribe sola.** Si el fichero está corrupto
   se aborta: regenerarla rompería la validez de toda la cadena anterior.

**Lo que la firma NO resuelve, y hay que decirlo:** mientras el token esté
conectado, quien tenga root en la máquina puede pedirle firmas. Protege contra
el robo de la identidad y contra la suplantación posterior, no contra el uso
durante un compromiso activo. Y una cadena guardada sólo aquí se puede recalcular
entera: **el anclaje externo del último eslabón** —a otra máquina, o a la
biblioteca LTO-9— es lo que cierra ese hueco, y es más barato que cualquier token.

## Qué se audita

| Evento | Origen |
|---|---|
| Inicio y cierre de sesión, fallos de autenticación | ya instrumentado |
| Alta, baja y cambio de usuarios y cuentas de servicio | ya instrumentado |
| Accesos denegados | ya instrumentado (`auth_error_audit`) |
| Cambios de configuración | ya instrumentado (`capture_changes`) |
| **Consultas ejecutadas** | **a añadir** |
| **Exportaciones de datos** | **a añadir** |

## Estado

- [x] Inventario de lo existente y de lo que falta
- [ ] Módulo `logeagle-audit` con los doce símbolos
- [ ] Indicador `logeagle` y cambio de los `cfg` de auditoría
- [ ] Flujo protegido y retención propia
- [x] Encadenamiento criptográfico
- [x] Firma, con respaldo de fichero y de token PKCS#11
- [ ] Anclaje externo del último eslabón
- [ ] Registro de consultas y exportaciones
