# Punto 9 — Autenticación contra el directorio

> Que cada técnico entre con su cuenta del dominio, no con un usuario
> compartido creado a mano.

## Lo que ya existe en el núcleo abierto

Igual que en auditoría, el andamiaje está hecho y es AGPL:

- `src/config/src/meta/user.rs` — `UserType::External` e `is_external`
  distinguen a quien viene de un directorio de quien es local.
- `src/config/src/meta/sso.rs` (688 líneas) y `src/db/src/sso_binding.rs`
  (3.567 líneas) — vinculación de identidades, modos de enlace, reintentos.
- `validate_user()` en `src/api/common/src/auth/validator.rs` — el punto único
  por el que pasa toda comprobación de credenciales.

Lo cerrado es el conector (`o2_dex`). Eso es lo que implementa este módulo.

## Lo implementado

`src/logeagle/auth/` (crate `logeagle-auth`), sobre `ldap3`. Ocho pruebas.

Dos modos de enlace, porque los directorios reales se organizan de formas
distintas:

- **Plantilla** — `uid={usuario},ou=personas,dc=...`. No necesita cuenta de
  servicio. Sirve cuando todos los usuarios cuelgan de la misma rama.
- **Búsqueda** — una cuenta de servicio localiza primero el DN y luego se enlaza
  con la contraseña del usuario. Necesario en Active Directory y cuando el
  identificador de entrada no coincide con el del árbol.

Los grupos del directorio se traducen a roles con una correspondencia simple
(`Sistemas:admin,Soporte:member`). El directorio devuelve el DN completo del
grupo, así que se compara también por nombre corto: nadie quiere escribir
`CN=Sistemas,OU=Grupos,DC=…` en la configuración.

    LOGEAGLE_LDAP_URL=ldaps://dc.dominio:636
    LOGEAGLE_LDAP_BASE=dc=cpasteur,dc=local
    LOGEAGLE_LDAP_USER_TEMPLATE=uid={usuario},ou=personas,dc=cpasteur,dc=local
    LOGEAGLE_LDAP_ROLE_MAP=Sistemas:admin,Soporte:member
    # o, para Active Directory:
    LOGEAGLE_LDAP_BIND_DN=cn=servicio,ou=servicio,dc=cpasteur,dc=local
    LOGEAGLE_LDAP_BIND_PASSWORD_FILE=/etc/logeagle/ldap.pass    # 0600
    LOGEAGLE_LDAP_FILTER=(sAMAccountName={usuario})

## Cuatro decisiones que no conviene revertir

1. **La reserva local no se toca.** Si el directorio no responde, el
   administrador local sigue entrando. Un SIEM inaccesible cuando falla el
   directorio es inútil justo cuando más falta hace: durante un incidente de red.
   Por eso `FalloLdap` **distingue** «credenciales incorrectas» de «directorio
   inalcanzable»: lo primero es cosa del usuario, lo segundo da paso a la reserva.
2. **La contraseña no se guarda nunca.** Se usa para el enlace y se descarta: ni
   se cachea ni se replica a la base local.
3. **Una contraseña vacía se rechaza antes de salir a la red.** Con el enlace
   anónimo permitido —que muchos directorios traen activado—, una contraseña
   vacía autenticaría a cualquiera.
4. **Sin grupo conocido no se entra**, salvo que se declare un rol por defecto
   explícitamente. Lo prudente es que estar en el directorio no baste para ver
   los registros de seguridad.

El secreto de la cuenta de servicio se lee preferentemente **de un fichero**, no
de una variable de entorno: las variables se ven en `ps` y en los volcados.

## Reserva cuando el directorio no responde

La regla, que es de seguridad y no de comodidad:

> **Se cae a credenciales locales cuando el directorio NO CONTESTA, nunca
> cuando contesta que no.**

La diferencia parece sutil y no lo es. Si el directorio responde «esa contraseña
es incorrecta» y aun así probáramos la local, bastaría conocer una contraseña
local antigua —de antes de que la cuenta pasara al dominio, o filtrada en su
día— para entrar saltándose el directorio. La reserva dejaría de ser una red de
seguridad y sería una puerta trasera.

Hay un segundo riesgo que conviene tener presente: **un atacante puede tumbar el
directorio a propósito** para forzar la caída a credenciales locales, que suelen
ser más débiles y rotarse menos. Por eso:

- La reserva no admite a cualquier cuenta local, **sólo a las declaradas**
  (`LOGEAGLE_LOCAL_ACCOUNTS`), pensadas para el administrador de emergencia y
  las cuentas de servicio.
- **Cada uso de la reserva queda marcado** (`Decision::Local { por_reserva: true }`)
  para que la auditoría lo registre: entrar por la reserva es, en sí mismo, un
  hecho que alguien debería mirar.
- Puede desactivarse (`LOGEAGLE_LDAP_FALLBACK=false`) para la postura estricta,
  aunque viene activada: dejar el sistema inaccesible durante un corte de
  directorio es peor que el riesgo que evita, siempre que el uso se audite.

    LOGEAGLE_LOCAL_ACCOUNTS=root,admin-emergencia
    LOGEAGLE_LDAP_FALLBACK=true

## Correspondencia de grupos a roles internos

Los roles que un grupo puede conceder son `admin`, `editor`, `viewer` y `user`.

**`root` queda deliberadamente fuera**, igual que las cuentas de máquina
(`service_account`, `sre_agent`). El motivo: quien administre el directorio
podría concederse el control total del sistema que registra lo que hace.

    LOGEAGLE_LDAP_ROLE_MAP=Sistemas:admin,Soporte:editor,Consultas:viewer

**La prioridad la da el orden de la configuración**, no el orden en que el
directorio devuelva los grupos, que es arbitrario. Quien escribe la política
controla qué gana cuando alguien pertenece a varios grupos.

### Por qué la correspondencia se valida y no se delega

El núcleo convierte texto a rol con `UserRole::from_str`, y en la edición
abierta ese conversor termina así:

```rust
#[cfg(not(feature = "enterprise"))]
_ => Ok(UserRole::Admin),
```

**Cualquier cadena que no reconozca se convierte en administrador.** Si alguien
escribiera `Sistemas:administrador` —con el rol mal escrito— todo ese grupo
entraría como administrador del sistema: una errata concediendo privilegios
máximos.

Por eso `MapaRoles::analizar` valida contra una lista cerrada y **falla al
arrancar** detallando cada entrada incorrecta, en vez de ignorarla en silencio o
pasársela al conversor del núcleo y confiar en que acierte.

## Pendiente

- [x] Enganchado en `validate_user()`: el directorio decide primero y, si la
      decisión es comprobar la cuenta local, sigue el camino de siempre. La
      configuración se lee una sola vez (`OnceLock`): consultar el entorno en
      cada intento de acceso sería trabajo inútil en el camino más caliente.
- [x] Los accesos por reserva y los rechazos emiten su propio evento auditable,
      con el motivo escrito. Una racha de rechazos contra cuentas distintas es
      la firma de un ataque por fuerza bruta, que es justo lo que este sistema
      existe para ver.
- [ ] Alta automática en la primera entrada correcta, con el rol que diga el
      grupo, apoyándose en `sso_binding`.
- [ ] Decidir contra qué directorio: el dominio `pasteur.local` o el Keycloak
      de 192.168.1.16 por OIDC, que sería la otra mitad del punto 9.
- [ ] Prueba de extremo a extremo contra un directorio real.

**Límite conocido:** sin OpenFGA no hay permisos finos por flujo o por panel. Se
resuelve «quién entra» con la granularidad gruesa de los roles abiertos; «qué
puede ver cada quien» en detalle queda fuera del alcance de la base.
