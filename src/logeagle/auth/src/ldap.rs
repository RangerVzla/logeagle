// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Conector LDAP / Active Directory.
//!
//! Dos decisiones gobiernan este módulo:
//!
//! 1. **La reserva local no se toca.** Si el directorio no responde, el
//!    administrador local sigue entrando. Un SIEM que se queda inaccesible
//!    cuando falla el directorio es inútil precisamente cuando más falta hace:
//!    durante un incidente que afecte a la red.
//! 2. **La contraseña no se guarda nunca.** Se usa para el enlace con el
//!    directorio y se descarta. No se cachea ni se replica a la base local.

use std::collections::HashMap;

/// Cómo se construye el identificador con el que se intenta el enlace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModoEnlace {
    /// Plantilla directa, con `{usuario}` donde va el nombre.
    /// Ej.: `uid={usuario},ou=personas,dc=cpasteur,dc=local`
    /// Es el modo simple: no necesita cuenta de servicio.
    Plantilla(String),
    /// Primero se busca al usuario con una cuenta de servicio y luego se enlaza
    /// con el DN encontrado. Necesario cuando los usuarios cuelgan de ramas
    /// distintas o el identificador de entrada no coincide con el del árbol.
    Busqueda {
        dn_servicio: String,
        clave_servicio: String,
        filtro: String,
    },
}

/// Configuración del directorio.
#[derive(Clone, Debug)]
pub struct ConfigLdap {
    /// URL del servidor: `ldaps://dc.dominio:636` o `ldap://dc.dominio:389`.
    pub url: String,
    /// Rama donde buscar.
    pub base: String,
    pub modo: ModoEnlace,
    /// Atributo que contiene el correo.
    pub atributo_correo: String,
    /// Atributo que contiene el nombre para mostrar.
    pub atributo_nombre: String,
    /// Correspondencia de grupo del directorio a rol de la aplicación.
    pub roles: HashMap<String, String>,
    /// Rol para quien se autentica pero no está en ningún grupo conocido.
    /// `None` significa que se le niega la entrada, que es lo prudente.
    pub rol_por_defecto: Option<String>,
    /// Segundos de espera. Corto a propósito: un directorio que tarda es un
    /// directorio caído, y la reserva local debe entrar en juego pronto.
    pub espera_segundos: u64,
    /// Si es `false`, se acepta cualquier certificado. **Sólo para pruebas.**
    pub verificar_certificado: bool,
}

/// Lo que el directorio dice de alguien que acaba de autenticarse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identidad {
    pub usuario: String,
    pub correo: String,
    pub nombre: String,
    pub grupos: Vec<String>,
    pub rol: String,
}

impl ConfigLdap {
    /// Lee la configuración del entorno. `None` si no está declarada: el
    /// directorio es opcional y sin él sólo funcionan las cuentas locales.
    pub fn desde_entorno() -> Option<Self> {
        let url = std::env::var("LOGEAGLE_LDAP_URL").ok()?;
        let base = std::env::var("LOGEAGLE_LDAP_BASE").unwrap_or_default();
        let modo = match std::env::var("LOGEAGLE_LDAP_BIND_DN") {
            Ok(dn) if !dn.is_empty() => ModoEnlace::Busqueda {
                dn_servicio: dn,
                clave_servicio: leer_secreto("LOGEAGLE_LDAP_BIND_PASSWORD_FILE")
                    .or_else(|| std::env::var("LOGEAGLE_LDAP_BIND_PASSWORD").ok())
                    .unwrap_or_default(),
                filtro: std::env::var("LOGEAGLE_LDAP_FILTER")
                    .unwrap_or_else(|_| "(sAMAccountName={usuario})".into()),
            },
            _ => ModoEnlace::Plantilla(
                std::env::var("LOGEAGLE_LDAP_USER_TEMPLATE")
                    .unwrap_or_else(|_| "{usuario}".into()),
            ),
        };
        Some(Self {
            url,
            base,
            modo,
            atributo_correo: std::env::var("LOGEAGLE_LDAP_ATTR_MAIL")
                .unwrap_or_else(|_| "mail".into()),
            atributo_nombre: std::env::var("LOGEAGLE_LDAP_ATTR_NAME")
                .unwrap_or_else(|_| "displayName".into()),
            roles: parsear_roles(&std::env::var("LOGEAGLE_LDAP_ROLE_MAP").unwrap_or_default()),
            rol_por_defecto: std::env::var("LOGEAGLE_LDAP_DEFAULT_ROLE").ok(),
            espera_segundos: std::env::var("LOGEAGLE_LDAP_TIMEOUT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(5),
            verificar_certificado: std::env::var("LOGEAGLE_LDAP_VERIFY_CERT")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true),
        })
    }

    /// Identificador con el que se intenta el enlace en modo plantilla.
    pub fn dn_de(&self, usuario: &str) -> Option<String> {
        match &self.modo {
            ModoEnlace::Plantilla(p) => Some(p.replace("{usuario}", usuario)),
            ModoEnlace::Busqueda { .. } => None,
        }
    }

    /// Rol que corresponde a unos grupos. El primero que case manda, para que
    /// el orden de la configuración sea la prioridad.
    pub fn rol_de(&self, grupos: &[String]) -> Option<String> {
        for g in grupos {
            let corto = nombre_corto_grupo(g);
            if let Some(r) = self.roles.get(&corto).or_else(|| self.roles.get(g)) {
                return Some(r.clone());
            }
        }
        self.rol_por_defecto.clone()
    }
}

/// Lee un secreto de un fichero, si la variable apunta a uno. Preferir fichero
/// a variable de entorno: las variables se ven en `ps` y en los volcados.
fn leer_secreto(var: &str) -> Option<String> {
    let ruta = std::env::var(var).ok()?;
    std::fs::read_to_string(ruta)
        .ok()
        .map(|s| s.trim().to_string())
}

/// `grupo1:rol1,grupo2:rol2`
fn parsear_roles(s: &str) -> HashMap<String, String> {
    s.split(',')
        .filter_map(|par| {
            let (g, r) = par.split_once(':')?;
            let (g, r) = (g.trim(), r.trim());
            (!g.is_empty() && !r.is_empty()).then(|| (g.to_string(), r.to_string()))
        })
        .collect()
}

/// De `CN=Sistemas,OU=Grupos,DC=cpasteur,DC=local` saca `Sistemas`.
///
/// Es necesario porque el directorio devuelve el DN completo del grupo, pero
/// nadie quiere escribir eso en la configuración de roles.
pub fn nombre_corto_grupo(dn: &str) -> String {
    dn.split(',')
        .next()
        .and_then(|p| p.split_once('='))
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| dn.to_string())
}

/// Por qué no se pudo autenticar. La distinción importa: unas credenciales
/// incorrectas son cosa del usuario; un directorio caído es cosa nuestra y debe
/// dejar paso a la reserva local.
#[derive(Debug, PartialEq, Eq)]
pub enum FalloLdap {
    /// El directorio contestó y dijo que no.
    Credenciales,
    /// El directorio no contestó, o contestó mal.
    Inalcanzable(String),
    /// Se autenticó, pero no pertenece a ningún grupo con rol asignado.
    SinRol,
}

impl std::fmt::Display for FalloLdap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credenciales => write!(f, "usuario o contraseña incorrectos"),
            Self::Inalcanzable(e) => write!(f, "el directorio no responde: {e}"),
            Self::SinRol => write!(f, "autenticado pero sin rol asignado en este sistema"),
        }
    }
}

/// Comprueba unas credenciales contra el directorio.
///
/// La contraseña se usa para el enlace y se descarta: no se guarda ni se cachea.
pub async fn autenticar(
    cfg: &ConfigLdap,
    usuario: &str,
    clave: &str,
) -> Result<Identidad, FalloLdap> {
    use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};

    // Una contraseña vacía con un enlace anónimo permitido autenticaría a
    // cualquiera. Se corta antes de salir a la red.
    if clave.is_empty() || usuario.is_empty() {
        return Err(FalloLdap::Credenciales);
    }

    let ajustes = LdapConnSettings::new()
        .set_conn_timeout(std::time::Duration::from_secs(cfg.espera_segundos))
        .set_no_tls_verify(!cfg.verificar_certificado);

    let (conn, mut ldap) = LdapConnAsync::with_settings(ajustes, &cfg.url)
        .await
        .map_err(|e| FalloLdap::Inalcanzable(e.to_string()))?;
    ldap3::drive!(conn);

    // En modo búsqueda hay que localizar primero el DN del usuario
    let (dn, filtro_usuario) = match &cfg.modo {
        ModoEnlace::Plantilla(_) => (
            cfg.dn_de(usuario).unwrap_or_default(),
            format!("({}={})", cfg.atributo_correo, usuario),
        ),
        ModoEnlace::Busqueda {
            dn_servicio,
            clave_servicio,
            filtro,
        } => {
            ldap.simple_bind(dn_servicio, clave_servicio)
                .await
                .map_err(|e| FalloLdap::Inalcanzable(e.to_string()))?
                .success()
                .map_err(|e| FalloLdap::Inalcanzable(format!("la cuenta de servicio no entra: {e}")))?;
            let f = filtro.replace("{usuario}", usuario);
            let (rs, _) = ldap
                .search(&cfg.base, Scope::Subtree, &f, vec!["dn"])
                .await
                .map_err(|e| FalloLdap::Inalcanzable(e.to_string()))?
                .success()
                .map_err(|e| FalloLdap::Inalcanzable(e.to_string()))?;
            let encontrado = rs
                .into_iter()
                .next()
                .map(|e| SearchEntry::construct(e).dn)
                .ok_or(FalloLdap::Credenciales)?;
            (encontrado, f)
        }
    };

    // El enlace con la contraseña del usuario es la comprobación real
    ldap.simple_bind(&dn, clave)
        .await
        .map_err(|e| FalloLdap::Inalcanzable(e.to_string()))?
        .success()
        .map_err(|_| FalloLdap::Credenciales)?;

    let atributos = vec![
        cfg.atributo_correo.as_str(),
        cfg.atributo_nombre.as_str(),
        "memberOf",
    ];
    let (rs, _) = ldap
        .search(&cfg.base, Scope::Subtree, &filtro_usuario, atributos)
        .await
        .map_err(|e| FalloLdap::Inalcanzable(e.to_string()))?
        .success()
        .map_err(|e| FalloLdap::Inalcanzable(e.to_string()))?;

    let entrada = rs.into_iter().next().map(SearchEntry::construct);
    let (correo, nombre, grupos) = match entrada {
        Some(e) => {
            let uno = |a: &str| e.attrs.get(a).and_then(|v| v.first()).cloned();
            (
                uno(&cfg.atributo_correo).unwrap_or_else(|| usuario.to_string()),
                uno(&cfg.atributo_nombre).unwrap_or_else(|| usuario.to_string()),
                e.attrs.get("memberOf").cloned().unwrap_or_default(),
            )
        }
        // Enlazó pero no se pudo leer su ficha: se acepta la autenticación y se
        // sigue con lo mínimo, porque el directorio ya dijo que la clave es buena.
        None => (usuario.to_string(), usuario.to_string(), Vec::new()),
    };

    let _ = ldap.unbind().await;

    let rol = cfg.rol_de(&grupos).ok_or(FalloLdap::SinRol)?;
    Ok(Identidad {
        usuario: usuario.to_string(),
        correo,
        nombre,
        grupos,
        rol,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_basica() -> ConfigLdap {
        ConfigLdap {
            url: "ldaps://dc.ejemplo:636".into(),
            base: "dc=ejemplo,dc=local".into(),
            modo: ModoEnlace::Plantilla("uid={usuario},ou=personas,dc=ejemplo,dc=local".into()),
            atributo_correo: "mail".into(),
            atributo_nombre: "displayName".into(),
            roles: parsear_roles("Sistemas:admin, Soporte:member"),
            rol_por_defecto: None,
            espera_segundos: 5,
            verificar_certificado: true,
        }
    }

    #[test]
    fn la_plantilla_construye_el_identificador() {
        assert_eq!(
            cfg_basica().dn_de("ylaya").unwrap(),
            "uid=ylaya,ou=personas,dc=ejemplo,dc=local"
        );
    }

    #[test]
    fn el_grupo_se_reconoce_por_su_nombre_corto() {
        assert_eq!(
            nombre_corto_grupo("CN=Sistemas,OU=Grupos,DC=ejemplo,DC=local"),
            "Sistemas"
        );
        assert_eq!(nombre_corto_grupo("Sistemas"), "Sistemas");
    }

    #[test]
    fn el_primer_grupo_que_casa_decide_el_rol() {
        let c = cfg_basica();
        let grupos = vec![
            "CN=Soporte,OU=Grupos,DC=ejemplo,DC=local".to_string(),
            "CN=Sistemas,OU=Grupos,DC=ejemplo,DC=local".to_string(),
        ];
        assert_eq!(c.rol_de(&grupos), Some("member".into()));
    }

    #[test]
    fn sin_grupo_conocido_y_sin_rol_por_defecto_no_se_entra() {
        let c = cfg_basica();
        assert_eq!(c.rol_de(&["CN=Otros,DC=x".to_string()]), None);
    }

    #[test]
    fn el_rol_por_defecto_se_aplica_solo_si_esta_declarado() {
        let mut c = cfg_basica();
        c.rol_por_defecto = Some("viewer".into());
        assert_eq!(c.rol_de(&["CN=Otros,DC=x".to_string()]), Some("viewer".into()));
    }

    #[tokio::test]
    async fn una_clave_vacia_se_rechaza_sin_salir_a_la_red() {
        // Con enlace anónimo permitido, una clave vacía autenticaría a cualquiera
        let c = cfg_basica();
        assert_eq!(autenticar(&c, "ylaya", "").await.unwrap_err(), FalloLdap::Credenciales);
        assert_eq!(autenticar(&c, "", "x").await.unwrap_err(), FalloLdap::Credenciales);
    }

    #[test]
    fn la_correspondencia_de_roles_tolera_espacios_y_entradas_sueltas() {
        let m = parsear_roles(" A : admin , basura, B:member ,");
        assert_eq!(m.get("A"), Some(&"admin".to_string()));
        assert_eq!(m.get("B"), Some(&"member".to_string()));
        assert_eq!(m.len(), 2, "lo que no tiene la forma grupo:rol se ignora");
    }

    #[test]
    fn un_directorio_caido_se_distingue_de_unas_credenciales_malas() {
        // La distinción es la que decide si entra en juego la reserva local
        assert_ne!(
            FalloLdap::Inalcanzable("x".into()),
            FalloLdap::Credenciales
        );
        assert!(FalloLdap::Inalcanzable("timeout".into()).to_string().contains("no responde"));
    }
}
