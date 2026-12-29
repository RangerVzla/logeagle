// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Política de reserva: qué hacer cuando el directorio no responde.
//!
//! La regla que gobierna este módulo, y que es de seguridad, no de comodidad:
//!
//! > **Se cae a credenciales locales cuando el directorio NO CONTESTA, nunca
//! > cuando contesta que no.**
//!
//! La diferencia parece sutil y no lo es. Si el directorio responde «esa
//! contraseña es incorrecta» y aun así probáramos la contraseña local, bastaría
//! con conocer una contraseña local antigua —de antes de que la cuenta pasara al
//! dominio, o filtrada en su día— para entrar saltándose el directorio. La
//! reserva dejaría de ser una red de seguridad y sería una puerta trasera.
//!
//! Y un segundo riesgo que conviene tener presente: **un atacante puede tumbar
//! el directorio a propósito** justo para forzar la caída a credenciales
//! locales, que suelen ser más débiles y rotarse menos. Por eso la reserva no
//! admite a cualquier cuenta local, sino sólo a las declaradas explícitamente, y
//! cada uso queda marcado para auditarlo: entrar por la reserva es, en sí mismo,
//! un hecho que alguien debería mirar.

use crate::ldap::{ConfigLdap, FalloLdap, Identidad, autenticar};

/// Qué debe hacer quien llama tras consultar la política.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// El directorio autenticó. Entra con el rol que diga el directorio.
    Directorio(Box<Identidad>),
    /// Hay que comprobar la contraseña contra la base local.
    /// `por_reserva` distingue el caso normal (no hay directorio configurado, o
    /// es una cuenta local declarada) del caso excepcional (el directorio está
    /// caído), que debe quedar auditado.
    Local { por_reserva: bool },
    /// No entra, y el motivo para registrarlo.
    Rechazar(String),
}

/// Configuración de la reserva.
#[derive(Clone, Debug, Default)]
pub struct ConfigReserva {
    /// Cuentas que pueden entrar con contraseña local aunque haya directorio.
    /// Pensado para el administrador de emergencia y las cuentas de servicio.
    pub cuentas_locales: Vec<String>,
    /// Si es `false`, un directorio caído deja a todo el mundo fuera salvo a las
    /// cuentas locales declaradas. Es la postura más estricta.
    pub permitir_reserva: bool,
}

impl ConfigReserva {
    pub fn desde_entorno() -> Self {
        Self {
            cuentas_locales: std::env::var("LOGEAGLE_LOCAL_ACCOUNTS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            // Por omisión la reserva está activa: dejar el sistema inaccesible
            // durante un corte de directorio es peor que el riesgo que evita,
            // siempre que el uso quede auditado.
            permitir_reserva: std::env::var("LOGEAGLE_LDAP_FALLBACK")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true),
        }
    }

    pub fn es_cuenta_local(&self, usuario: &str) -> bool {
        let u = usuario.to_lowercase();
        self.cuentas_locales.iter().any(|c| *c == u)
    }
}

/// Decide cómo autenticar a alguien.
///
/// `cfg_ldap` en `None` significa que no hay directorio configurado: todo es
/// local y no hay nada excepcional que registrar.
pub async fn decidir(
    cfg_ldap: Option<&ConfigLdap>,
    reserva: &ConfigReserva,
    usuario: &str,
    clave: &str,
) -> Decision {
    let Some(cfg) = cfg_ldap else {
        return Decision::Local { por_reserva: false };
    };

    // Las cuentas declaradas como locales no se consultan al directorio: no
    // están ahí, y preguntar sólo generaría fallos de autenticación espurios
    // que ensucian el registro del propio directorio.
    if reserva.es_cuenta_local(usuario) {
        return Decision::Local { por_reserva: false };
    }

    match autenticar(cfg, usuario, clave).await {
        Ok(identidad) => Decision::Directorio(Box::new(identidad)),

        // El directorio contestó que no. NO se prueba la contraseña local:
        // hacerlo convertiría la reserva en una puerta trasera.
        Err(FalloLdap::Credenciales) => {
            Decision::Rechazar("usuario o contraseña incorrectos".into())
        }

        // Autenticó pero no tiene rol: es una decisión del directorio, no un
        // fallo. Tampoco se cae a local.
        Err(FalloLdap::SinRol) => Decision::Rechazar(
            "la cuenta existe en el directorio pero no pertenece a ningún grupo con acceso a este sistema".into(),
        ),

        // El directorio no responde: aquí sí entra la reserva.
        Err(FalloLdap::Inalcanzable(motivo)) => {
            if reserva.permitir_reserva {
                log::warn!(
                    "reserva de autenticación en uso para «{usuario}»: el directorio no responde ({motivo}). \
                     Este acceso queda marcado para auditoría."
                );
                Decision::Local { por_reserva: true }
            } else {
                log::error!("el directorio no responde ({motivo}) y la reserva está desactivada");
                Decision::Rechazar(format!(
                    "el directorio no está disponible y la reserva está desactivada: {motivo}"
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldap::ModoEnlace;
    use crate::roles::MapaRoles;

    /// Apunta a un puerto donde no hay nada: el enlace falla por inalcanzable,
    /// que es justo la rama que interesa probar.
    fn ldap_caido() -> ConfigLdap {
        ConfigLdap {
            url: "ldap://127.0.0.1:1".into(),
            base: "dc=x".into(),
            modo: ModoEnlace::Plantilla("uid={usuario},dc=x".into()),
            atributo_correo: "mail".into(),
            atributo_nombre: "cn".into(),
            roles: MapaRoles::default(),
            rol_por_defecto: None,
            espera_segundos: 1,
            verificar_certificado: true,
        }
    }

    fn reserva_con(cuentas: &[&str], permitir: bool) -> ConfigReserva {
        ConfigReserva {
            cuentas_locales: cuentas.iter().map(|s| s.to_string()).collect(),
            permitir_reserva: permitir,
        }
    }

    #[tokio::test]
    async fn sin_directorio_configurado_todo_es_local_y_no_es_excepcional() {
        let d = decidir(None, &reserva_con(&[], true), "ylaya", "x").await;
        assert_eq!(d, Decision::Local { por_reserva: false });
    }

    #[tokio::test]
    async fn una_cuenta_declarada_local_no_molesta_al_directorio() {
        let d = decidir(
            Some(&ldap_caido()),
            &reserva_con(&["admin"], true),
            "ADMIN",
            "x",
        )
        .await;
        assert_eq!(
            d,
            Decision::Local { por_reserva: false },
            "y la comparación no distingue mayúsculas"
        );
    }

    #[tokio::test]
    async fn un_directorio_caido_activa_la_reserva_y_lo_marca() {
        let d = decidir(Some(&ldap_caido()), &reserva_con(&[], true), "ylaya", "x").await;
        assert_eq!(
            d,
            Decision::Local { por_reserva: true },
            "entrar por la reserva tiene que quedar marcado para auditarlo"
        );
    }

    #[tokio::test]
    async fn con_la_reserva_desactivada_un_directorio_caido_deja_fuera() {
        let d = decidir(Some(&ldap_caido()), &reserva_con(&[], false), "ylaya", "x").await;
        match d {
            Decision::Rechazar(m) => assert!(m.contains("no está disponible")),
            otra => panic!("se esperaba rechazo, llegó {otra:?}"),
        }
    }

    #[tokio::test]
    async fn una_clave_vacia_se_rechaza_sin_caer_a_local() {
        // La clave vacía la corta `autenticar` como credenciales incorrectas,
        // y ESO no debe abrir la puerta a la contraseña local.
        let d = decidir(Some(&ldap_caido()), &reserva_con(&[], true), "ylaya", "").await;
        assert!(
            matches!(d, Decision::Rechazar(_)),
            "unas credenciales rechazadas nunca pueden derivar en comprobación local"
        );
    }

    #[test]
    fn la_reserva_viene_activada_de_fabrica() {
        unsafe { std::env::remove_var("LOGEAGLE_LDAP_FALLBACK") };
        assert!(
            ConfigReserva::desde_entorno().permitir_reserva,
            "dejar el sistema inaccesible durante un corte de directorio es peor que el riesgo que evita"
        );
    }

    #[test]
    fn la_lista_de_cuentas_locales_tolera_espacios_y_vacios() {
        unsafe { std::env::set_var("LOGEAGLE_LOCAL_ACCOUNTS", " root , , Admin ") };
        let c = ConfigReserva::desde_entorno();
        unsafe { std::env::remove_var("LOGEAGLE_LOCAL_ACCOUNTS") };
        assert_eq!(c.cuentas_locales, vec!["root", "admin"]);
    }
}
