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

## Anclaje externo

Es la pieza que convierte la cadena en prueba, y la más barata de las tres
protecciones. Una cadena guardada **sólo aquí** detecta una edición puntual,
pero no una reescritura completa: quien tenga root puede rehacer todos los
registros y recalcular la cadena entera, que quedará coherente consigo misma.
Sacar el resumen de la máquina es lo que cierra ese hueco.

Tres anclas, **todas opcionales y combinables**. Cada una se activa sola si su
configuración está presente; ninguna excluye a las demás, y usar varias es lo
razonable: son baratas y fallan por motivos distintos.

### 1. Repositorio externo

    LOGEAGLE_ANCHOR_GIT_PATH=/var/lib/logeagle/anclaje     # clon local
    LOGEAGLE_ANCHOR_GIT_FILE=anclajes.txt                  # opcional
    LOGEAGLE_ANCHOR_GIT_BRANCH=main                        # opcional
    LOGEAGLE_ANCHOR_GIT_REMOTE=origin                      # opcional

Añade una línea y la publica. El historial queda con las fechas del servidor
remoto, que no se reescriben desde aquí sin credenciales distintas de las de
este equipo. **Lo que ancla es el `push`**: hasta ese momento todo sigue siendo
local y un atacante con root podría rehacerlo.

### 2. Correo externo

    LOGEAGLE_ANCHOR_MAIL_TO=auditoria@dominio-externo
    LOGEAGLE_ANCHOR_MAIL_CMD=/usr/bin/mail                 # opcional

La marca de tiempo la pone el servidor de destino y el mensaje queda en un buzón
fuera de esta red. Se delega en un comando del sistema (`mail`, `msmtp`,
`sendmail`) en vez de hablar SMTP: funciona con lo que ya haya configurado, sin
dependencias nuevas ni otra credencial que guardar.

### 3. Sello de tiempo RFC 3161

    LOGEAGLE_ANCHOR_TSA_URL=https://freetsa.org/tsr
    LOGEAGLE_ANCHOR_TSA_DIR=/var/lib/logeagle/sellos       # opcional

El único de los tres que produce algo **verificable por cualquiera sin confiar
en nosotros**: la autoridad firma la pareja (resumen, fecha). Es lo que se
querría si el registro tiene que sostenerse ante alguien externo.

La petición (`TimeStampReq`) se arma a mano en DER: la estructura es pequeña y
fija, así que no hace falta ni una biblioteca ASN.1 ni depender del binario
`openssl` en ejecución. **Validado**: `openssl ts -query -in … -text` la
interpreta correctamente (versión 1, SHA-256, resumen íntegro, `certReq: yes`).
La respuesta se guarda tal cual; verificarla es trabajo de `openssl ts -verify`,
que es justo lo que haría un tercero.

### Qué pasa cuando una falla

**Un fallo al anclar no detiene la auditoría.** Es lo contrario de la firma: si
un token declarado no responde, el arranque falla; aquí degradar es correcto,
porque un servicio externo caído no puede dejar al sistema sin registrar. El
fallo se devuelve y se anota —nunca se traga— y las demás anclas siguen.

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

### Hecho

- [x] Inventario de lo existente y de lo que falta
- [x] Módulo `logeagle-audit`: cola, cadena de integridad, firma y anclaje
- [x] Encadenamiento criptográfico SHA-256 persistido
- [x] Firma, con respaldo de fichero y de token PKCS#11
- [x] Anclaje externo: repositorio, correo y sello RFC 3161
- [x] 18 pruebas; compila con y sin `--features pkcs11`

### Pendiente

**P1 — Integración.** Hecha, y por una vía más barata que la prevista.

La idea inicial era activar las 24 llamadas de auditoría del núcleo cambiando
sus `cfg`. Al medirlo resultaron estar repartidas por **41 ficheros**, no quince:
demasiada superficie tocada para algo que hay que rehacer en cada integración
con el upstream.

La vía buena apareció al mirar el router: `audit_middleware` **ya está duplicada
por `cfg`**, y la rama `not(feature = "enterprise")` es un paso directo que no
audita nada. Sustituirla cuesta **una función en un fichero**, y de paso captura
algo que las 24 llamadas no cubren: **qué consultas se ejecutaron**.

- [x] Indicador `logeagle` declarado y propagado
- [x] Capa `logeagle_audit::http::capa_auditoria` enganchada en el router
- [x] Compila con y sin el indicador
- [x] Tarea de fondo que vacía la cola, encadena el bloque, lo firma y lo escribe

### Dónde acaba la auditoría, y por qué

**A fichero, no a un flujo del propio motor.** Sería natural que la auditoría
acabara en un flujo más, consultable desde la interfaz. El problema es de quién
depende: si el registro de lo que hace el sistema vive dentro del sistema, quien
lo manipule se lleva por delante también su propio rastro, y un fallo del motor
deja de auditar justo cuando más interesa saber qué pasó.

Escribir a fichero desacopla las dos cosas. El fichero es la fuente, su cadena
lo protege, y de ahí lo recoge el mismo recolector que ya lleva el resto de
registros al motor. Si el motor cae, la auditoría sigue.

    <ZO_DATA_DIR>/audit/
    ├── auditoria-AAAAMMDD.ndjson   un registro por línea; al cierre de cada
    │                               bloque, una línea con el eslabón y su firma
    ├── cadena.json                 último eslabón, para continuar tras reiniciar
    └── firma.key                   clave del respaldo de fichero (0600)

Cuatro detalles deliberados:

- **Si no hay nada pendiente no se escribe ni se encadena.** Un eslabón vacío
  cada diez segundos llenaría la cadena de ruido sin aportar nada.
- **El desbordamiento de la cola se escribe en el propio fichero**, con el
  número de registros perdidos. Un vacío mudo es indistinguible de que no
  pasara nada.
- **`sync_all()` antes de dar el bloque por escrito**: un corte de corriente no
  puede dejar la cadena apuntando a un contenido que nunca llegó al disco.
- **Si el publicador no arranca, el arranque lo grita** (`AUDITORÍA
  DESACTIVADA`) en vez de seguir en silencio. Nadie debe creer que está
  auditando cuando no lo está.

**P2 — Flujo protegido.** Retención propia para `_logeagle_audit` y bloqueo del
borrado desde la interfaz. Sin esto, el auditado puede borrar su rastro.

**P3 — Registro de consultas.** Hecho en la misma capa: el cuerpo de las rutas
de búsqueda se conserva (recortado a 8 KB y con los campos sensibles ocultos),
así queda constancia del SQL ejecutado. Falta anotar cuántos registros devolvió
cada consulta, que es lo que distingue una comprobación de una extracción masiva.

**P4 — Trabajo periódico de anclaje.** Diario: toma el último eslabón, lo ancla
en las anclas configuradas y guarda las constancias.

**P5 — Herramienta de verificación.** Un subcomando que recorra la cadena, valide
las firmas y contraste con los anclajes externos. Hoy la verificación existe como
función, pero no hay forma de lanzarla desde fuera.

### Decidido y no pendiente

- **vTPM descartado** para firmar: su estado es un fichero en el almacenamiento
  del nodo Proxmox, así que cae con el mismo acceso que una clave en disco. El
  token USB sí aporta, al coste de atar la máquina virtual a un nodo físico
  (el paso del USB impide la migración en vivo).
- **WORM aplazado** hasta que se decida el almacenamiento: necesita objetos con
  bloqueo (MinIO o S3) o volcado a la biblioteca LTO-9.
