// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Correspondencia entre grupos del directorio y roles internos.
//!
//! **Por qué este módulo valida en lugar de delegar.** El núcleo convierte
//! texto a rol con `UserRole::from_str`, y en la edición abierta ese conversor
//! termina así:
//!
//! ```text
//! #[cfg(not(feature = "enterprise"))]
//! _ => Ok(UserRole::Admin),
//! ```
//!
//! Es decir: **cualquier cadena que no reconozca se convierte en administrador**.
//! Si alguien escribiera `Sistemas:administrador` en la configuración —con el
//! rol mal escrito— todo ese grupo entraría como administrador del sistema. Una
//! errata concedería privilegios máximos.
//!
//! Por eso aquí la correspondencia se valida contra una lista cerrada y se
//! rechaza al arrancar lo que no encaje, en vez de pasárselo al conversor del
//! núcleo y confiar en que acierte.

use std::collections::HashMap;
use std::fmt;

/// Roles que un grupo del directorio puede conceder.
///
/// `root` queda deliberadamente fuera: es el superusuario de la instalación y
/// no debe poder otorgarse desde el directorio, porque quien administre el
/// directorio podría concederse el control total del sistema de auditoría —
/// justo el que registra lo que hace—. Las cuentas de máquina
/// (`service_account`, `sre_agent`) tampoco: no son personas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RolInterno {
    Admin,
    Editor,
    Viewer,
    User,
}

impl RolInterno {
    /// El nombre exacto que entiende el núcleo. Debe coincidir con los literales
    /// de `UserRole::from_str`, que usa `snake_case`.
    pub fn como_texto(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Editor => "editor",
            Self::Viewer => "viewer",
            Self::User => "user",
        }
    }

    /// Reconoce un rol escrito en la configuración. Tolera mayúsculas y espacios
    /// —son erratas inofensivas— pero **no inventa**: lo que no reconoce se
    /// rechaza.
    pub fn reconocer(texto: &str) -> Option<Self> {
        match texto.trim().to_lowercase().as_str() {
            "admin" => Some(Self::Admin),
            "editor" => Some(Self::Editor),
            "viewer" => Some(Self::Viewer),
            "user" => Some(Self::User),
            _ => None,
        }
    }

    pub fn asignables() -> &'static [&'static str] {
        &["admin", "editor", "viewer", "user"]
    }
}

impl fmt::Display for RolInterno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.como_texto())
    }
}

/// Correspondencia validada de grupo a rol. Construirla con éxito garantiza que
/// todos los roles existen; a partir de ahí no hay cadenas sueltas que puedan
/// derivar en un privilegio no previsto.
#[derive(Clone, Debug, Default)]
pub struct MapaRoles {
    /// En orden: el primer grupo que case decide, para que la prioridad sea la
    /// del orden escrito en la configuración.
    pares: Vec<(String, RolInterno)>,
}

impl MapaRoles {
    /// Construye la correspondencia desde `grupo1:rol1,grupo2:rol2`.
    ///
    /// Devuelve error con el detalle de cada entrada mal escrita en lugar de
    /// ignorarla: una correspondencia silenciosamente incompleta deja gente sin
    /// acceso, o peor, con el acceso equivocado.
    pub fn analizar(texto: &str) -> Result<Self, ErrorMapa> {
        let mut pares = Vec::new();
        let mut malas = Vec::new();
        for entrada in texto.split(',') {
            let entrada = entrada.trim();
            if entrada.is_empty() {
                continue;
            }
            match entrada.split_once(':') {
                Some((grupo, rol)) => {
                    let grupo = grupo.trim();
                    if grupo.is_empty() {
                        malas.push(format!("«{entrada}»: falta el nombre del grupo"));
                        continue;
                    }
                    match RolInterno::reconocer(rol) {
                        Some(r) => pares.push((grupo.to_string(), r)),
                        None if rol.trim().eq_ignore_ascii_case("root") => malas.push(format!(
                            "«{entrada}»: el rol root no puede concederse desde el directorio"
                        )),
                        None => malas.push(format!(
                            "«{entrada}»: el rol «{}» no existe; los válidos son {}",
                            rol.trim(),
                            RolInterno::asignables().join(", ")
                        )),
                    }
                }
                None => malas.push(format!("«{entrada}»: falta el rol, se escribe grupo:rol")),
            }
        }
        if malas.is_empty() {
            Ok(Self { pares })
        } else {
            Err(ErrorMapa(malas))
        }
    }

    /// Rol que corresponde a unos grupos del directorio. El primero que case
    /// manda. Compara por nombre corto y por DN completo, porque el directorio
    /// devuelve `CN=Sistemas,OU=…` y nadie escribe eso en la configuración.
    pub fn rol_de(&self, grupos: &[String], por_defecto: Option<RolInterno>) -> Option<RolInterno> {
        let cortos: Vec<String> = grupos
            .iter()
            .map(|g| crate::ldap::nombre_corto_grupo(g))
            .collect();
        // El bucle externo recorre la configuración, no los grupos: la
        // prioridad tiene que ser la que escribió quien define la política, no
        // el orden en que el directorio devuelva los grupos, que es arbitrario.
        for (nombre, rol) in &self.pares {
            let casa = cortos.iter().any(|c| nombre.eq_ignore_ascii_case(c))
                || grupos.iter().any(|g| nombre.eq_ignore_ascii_case(g));
            if casa {
                return Some(*rol);
            }
        }
        por_defecto
    }

    pub fn esta_vacio(&self) -> bool {
        self.pares.is_empty()
    }

    pub fn como_mapa(&self) -> HashMap<String, String> {
        self.pares
            .iter()
            .map(|(g, r)| (g.clone(), r.como_texto().to_string()))
            .collect()
    }
}

/// Entradas de la correspondencia que no se pudieron interpretar.
#[derive(Debug, PartialEq, Eq)]
pub struct ErrorMapa(pub Vec<String>);

impl fmt::Display for ErrorMapa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "la correspondencia de grupos a roles tiene errores: {}",
            self.0.join("; ")
        )
    }
}

impl std::error::Error for ErrorMapa {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn una_correspondencia_correcta_se_acepta() {
        let m = MapaRoles::analizar("Sistemas:admin, Soporte:editor, Consultas:viewer").unwrap();
        let g = |n: &str| vec![format!("CN={n},OU=Grupos,DC=cpasteur,DC=local")];
        assert_eq!(m.rol_de(&g("Sistemas"), None), Some(RolInterno::Admin));
        assert_eq!(m.rol_de(&g("Soporte"), None), Some(RolInterno::Editor));
        assert_eq!(m.rol_de(&g("Consultas"), None), Some(RolInterno::Viewer));
    }

    #[test]
    fn un_rol_mal_escrito_se_rechaza_en_vez_de_volverse_administrador() {
        // Ésta es la prueba que justifica el módulo: el conversor del núcleo
        // devolvería Admin para «administrador» en la edición abierta.
        let e = MapaRoles::analizar("Sistemas:administrador").unwrap_err();
        assert!(e.to_string().contains("no existe"));
        assert!(e.to_string().contains("admin, editor, viewer, user"));
    }

    #[test]
    fn el_rol_root_no_se_concede_desde_el_directorio() {
        let e = MapaRoles::analizar("Sistemas:root").unwrap_err();
        assert!(
            e.to_string().contains("no puede concederse"),
            "quien administre el directorio no debe poder darse el control del sistema que lo audita"
        );
    }

    #[test]
    fn las_cuentas_de_maquina_tampoco_se_conceden() {
        assert!(MapaRoles::analizar("Grupo:service_account").is_err());
        assert!(MapaRoles::analizar("Grupo:sre_agent").is_err());
    }

    #[test]
    fn una_entrada_mal_formada_no_se_ignora_en_silencio() {
        let e = MapaRoles::analizar("Sistemas:admin, basura, :viewer").unwrap_err();
        assert_eq!(e.0.len(), 2, "cada error se informa por separado");
        assert!(e.to_string().contains("falta el rol"));
        assert!(e.to_string().contains("falta el nombre del grupo"));
    }

    #[test]
    fn el_orden_escrito_es_la_prioridad() {
        let m = MapaRoles::analizar("Soporte:viewer, Sistemas:admin").unwrap();
        let grupos = vec![
            "CN=Sistemas,DC=x".to_string(),
            "CN=Soporte,DC=x".to_string(),
        ];
        // Soporte va primero en la configuración, así que gana aunque el usuario
        // esté antes en Sistemas
        assert_eq!(m.rol_de(&grupos, None), Some(RolInterno::Viewer));
    }

    #[test]
    fn sin_coincidencia_se_aplica_el_rol_por_defecto_solo_si_lo_hay() {
        let m = MapaRoles::analizar("Sistemas:admin").unwrap();
        let otros = vec!["CN=Otros,DC=x".to_string()];
        assert_eq!(m.rol_de(&otros, None), None);
        assert_eq!(m.rol_de(&otros, Some(RolInterno::Viewer)), Some(RolInterno::Viewer));
    }

    #[test]
    fn los_nombres_coinciden_con_los_que_entiende_el_nucleo() {
        // Si el upstream renombra un rol, esta prueba sigue pasando pero la
        // conversión fallaría: por eso los literales están aquí explícitos y
        // documentados contra UserRole::from_str.
        assert_eq!(RolInterno::Admin.como_texto(), "admin");
        assert_eq!(RolInterno::Editor.como_texto(), "editor");
        assert_eq!(RolInterno::Viewer.como_texto(), "viewer");
        assert_eq!(RolInterno::User.como_texto(), "user");
    }

    #[test]
    fn se_toleran_mayusculas_y_espacios_en_el_rol() {
        assert_eq!(RolInterno::reconocer(" ADMIN "), Some(RolInterno::Admin));
        assert_eq!(RolInterno::reconocer("Viewer"), Some(RolInterno::Viewer));
        assert_eq!(RolInterno::reconocer("jefe"), None);
    }
}
