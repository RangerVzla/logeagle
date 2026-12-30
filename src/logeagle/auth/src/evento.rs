// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Eventos de autenticación que la auditoría debe conservar.
//!
//! Entrar por la reserva local no es un detalle de funcionamiento: significa
//! que el directorio no respondió, y eso puede ser un corte o puede ser alguien
//! tumbándolo a propósito para forzar el uso de contraseñas locales. Queda
//! registrado con el motivo, para que se pueda revisar después.

use logeagle_audit::auditor::{AuditMessage, AuditTarget, Protocol, ResponseMeta, enqueue};

/// Marca de un acceso concedido por la reserva.
pub const ACTIVIDAD_RESERVA: &str = "login_por_reserva";

fn ahora_micros() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// Registra que alguien entró con credenciales locales porque el directorio no
/// respondía.
pub async fn registrar_uso_de_reserva(usuario: &str, motivo: &str, origen: Option<String>) {
    log::warn!("acceso por reserva de «{usuario}»: {motivo}");
    enqueue(AuditMessage {
        login_ip: origen,
        user_agent: None,
        user_email: usuario.to_string(),
        org_id: "_meta".into(),
        _timestamp: ahora_micros(),
        protocol: Protocol::Http,
        response_meta: ResponseMeta {
            http_method: "POST".into(),
            http_path: "/auth/login".into(),
            http_body: String::new(),
            http_query_params: String::new(),
            http_response_code: 200,
            error_msg: Some(format!("reserva local en uso: {motivo}")),
            trace_id: None,
        },
        delegated: None,
        mobile: None,
        fleet_id: None,
        target: Some(ACTIVIDAD_RESERVA.into()),
        v2: AuditTarget::default(),
    })
    .await;
}

/// Registra un intento rechazado. Interesa porque una racha de rechazos contra
/// cuentas distintas es la firma de un ataque por fuerza bruta, y es justo lo
/// que este sistema existe para ver.
pub async fn registrar_rechazo(usuario: &str, motivo: &str, origen: Option<String>) {
    enqueue(AuditMessage {
        login_ip: origen,
        user_agent: None,
        user_email: usuario.to_string(),
        org_id: "_meta".into(),
        _timestamp: ahora_micros(),
        protocol: Protocol::Http,
        response_meta: ResponseMeta {
            http_method: "POST".into(),
            http_path: "/auth/login".into(),
            http_body: String::new(),
            http_query_params: String::new(),
            http_response_code: 401,
            error_msg: Some(motivo.to_string()),
            trace_id: None,
        },
        delegated: None,
        mobile: None,
        fleet_id: None,
        target: Some("login_rechazado".into()),
        v2: AuditTarget::default(),
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use logeagle_audit::auditor::drain;

    /// Una sola prueba para los dos eventos: la cola es un estático compartido,
    /// así que dos pruebas que la drenen en paralelo se pisan entre sí.
    #[tokio::test]
    async fn los_eventos_de_autenticacion_quedan_registrados_con_su_motivo() {
        let _ = drain();
        registrar_uso_de_reserva("ylaya", "el directorio no responde", Some("10.0.0.5".into()))
            .await;
        registrar_rechazo("intruso", "usuario o contraseña incorrectos", None).await;

        let (msgs, _) = drain();
        let buscar = |t: &str| {
            msgs.iter()
                .find(|m| m.target.as_deref() == Some(t))
                .unwrap_or_else(|| panic!("falta el evento «{t}»"))
        };

        let reserva = buscar(ACTIVIDAD_RESERVA);
        assert_eq!(reserva.user_email, "ylaya");
        assert_eq!(reserva.login_ip.as_deref(), Some("10.0.0.5"));
        assert!(
            reserva
                .response_meta
                .error_msg
                .as_deref()
                .unwrap_or("")
                .contains("no responde"),
            "el motivo tiene que quedar escrito, no sólo el hecho"
        );

        let rechazo = buscar("login_rechazado");
        assert_eq!(rechazo.user_email, "intruso");
        assert_eq!(
            rechazo.response_meta.http_response_code, 401,
            "una racha de rechazos es la firma de un ataque por fuerza bruta"
        );
    }
}
