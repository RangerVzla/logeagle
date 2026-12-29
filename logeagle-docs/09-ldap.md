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

## Pendiente

- [ ] Enganchar en `validate_user()`: si el usuario no existe en local o está
      marcado como externo, preguntar al directorio.
- [ ] Alta automática en la primera entrada correcta, con el rol que diga el
      grupo, apoyándose en `sso_binding`.
- [ ] Decidir contra qué directorio: el dominio `pasteur.local` o el Keycloak
      de 192.168.1.16 por OIDC, que sería la otra mitad del punto 9.
- [ ] Prueba de extremo a extremo contra un directorio real.

**Límite conocido:** sin OpenFGA no hay permisos finos por flujo o por panel. Se
resuelve «quién entra» con la granularidad gruesa de los roles abiertos; «qué
puede ver cada quien» en detalle queda fuera del alcance de la base.
