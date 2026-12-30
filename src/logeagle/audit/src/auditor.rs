// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! El mensaje de auditoría y su cola.
//!
//! Dos reglas que gobiernan el diseño:
//!
//! 1. **Auditar no puede frenar lo auditado.** `enqueue` nunca espera a que el
//!    registro se escriba: encola y devuelve. Una auditoría que ralentiza cada
//!    petición acaba desactivada, y una auditoría desactivada no existe.
//! 2. **Un fallo al escribir no puede perderse en silencio.** Si la cola se
//!    desborda, se registra el hecho: "faltan N registros" es información
//!    auditable; un hueco mudo, no.

use std::collections::VecDeque;

use config::meta::audit::ChangeAction;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Flujo donde aterriza la auditoría. Va aparte del resto a propósito: tiene su
/// propia retención y no se borra desde la interfaz (ver `logeagle-docs/20-auditoria.md`).
pub const AUDIT_STREAM: &str = "_logeagle_audit";

/// Tope de la cola. Al desbordarse se descartan los MÁS ANTIGUOS y se cuenta el
/// descarte: ante un pico, el pasado remoto importa menos que el minuto en curso.
const COLA_MAX: usize = 10_000;

/// Por dónde llegó la petición auditada.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Http,
    Grpc,
    Ws,
}

/// Qué respondió el sistema. El cuerpo y los parámetros se guardan redactados.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ResponseMeta {
    pub http_method: String,
    pub http_path: String,
    pub http_body: String,
    pub http_query_params: String,
    pub http_response_code: u16,
    pub error_msg: Option<String>,
    pub trace_id: Option<String>,
}

/// Sobre qué objeto se actuó, cuando la acción cambia algo.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuditTarget {
    pub object_type: Option<String>,
    pub object_id: Option<String>,
    pub action: Option<ChangeAction>,
    pub caused_by: Option<String>,
}

/// Un registro de auditoría.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuditMessage {
    pub login_ip: Option<String>,
    pub user_agent: Option<String>,
    pub user_email: String,
    pub org_id: String,
    pub _timestamp: i64,
    pub protocol: Protocol,
    pub response_meta: ResponseMeta,
    pub delegated: Option<String>,
    pub mobile: Option<String>,
    pub fleet_id: Option<String>,
    pub target: Option<String>,
    pub v2: AuditTarget,
}

static COLA: Mutex<Option<VecDeque<AuditMessage>>> = Mutex::new(None);
static DESCARTADOS: Mutex<u64> = Mutex::new(0);

/// La cola es un estático compartido y `cargo test` ejecuta las pruebas en
/// paralelo dentro del mismo proceso: dos que la drenen a la vez se roban los
/// mensajes y fallan de forma intermitente. Las pruebas que la tocan toman este
/// candado para turnarse.
#[cfg(test)]
pub(crate) static CANDADO_COLA: Mutex<()> = Mutex::new(());

/// Encola un registro sin esperar a que se escriba.
pub async fn enqueue(message: AuditMessage) {
    let mut cola = COLA.lock();
    let q = cola.get_or_insert_with(|| VecDeque::with_capacity(256));
    if q.len() >= COLA_MAX {
        q.pop_front();
        let mut d = DESCARTADOS.lock();
        *d += 1;
        // Se avisa una vez por cada mil, para no convertir el desborde en otra inundación
        if *d % 1_000 == 1 {
            log::warn!(
                "auditoría: cola llena ({COLA_MAX}), {} registros descartados hasta ahora",
                *d
            );
        }
    }
    q.push_back(message);
}

/// Saca lo encolado para publicarlo. Devuelve también cuántos se perdieron, de
/// modo que el hueco quede registrado en lugar de desaparecer.
pub fn drain() -> (Vec<AuditMessage>, u64) {
    let mut cola = COLA.lock();
    let msgs = match cola.as_mut() {
        Some(q) => q.drain(..).collect(),
        None => Vec::new(),
    };
    let mut d = DESCARTADOS.lock();
    let perdidos = *d;
    *d = 0;
    (msgs, perdidos)
}

/// Cuántos registros esperan publicación.
pub fn pendientes() -> usize {
    COLA.lock().as_ref().map_or(0, VecDeque::len)
}

/// Oculta el contenido de campos sensibles conservando su presencia: interesa
/// saber que la petición llevaba una contraseña, nunca cuál era.
pub fn redacted_state(cuerpo: &str) -> String {
    const SENSIBLES: [&str; 6] = [
        "password",
        "token",
        "secret",
        "authorization",
        "api_key",
        "client_secret",
    ];
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(cuerpo) else {
        // Si no es JSON no se adivina su estructura: se guarda sólo el tamaño.
        return format!("<{} bytes sin estructura>", cuerpo.len());
    };
    redactar(&mut v, &SENSIBLES);
    v.to_string()
}

fn redactar(v: &mut serde_json::Value, sensibles: &[&str]) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, val) in m.iter_mut() {
                if sensibles.iter().any(|s| k.to_lowercase().contains(s)) {
                    *val = serde_json::Value::String("<redactado>".into());
                } else {
                    redactar(val, sensibles);
                }
            }
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| redactar(x, sensibles)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn la_cola_descarta_lo_viejo_y_cuenta_la_perdida() {
        let _turno = CANDADO_COLA.lock();
        let _ = drain();
        for i in 0..(COLA_MAX + 5) {
            enqueue(AuditMessage {
                user_email: format!("u{i}@x"),
                ..Default::default()
            })
            .await;
        }
        let (msgs, perdidos) = drain();
        assert_eq!(msgs.len(), COLA_MAX, "la cola no debe crecer sin límite");
        assert_eq!(perdidos, 5, "la pérdida tiene que quedar contada");
        assert_eq!(
            msgs[0].user_email, "u5@x",
            "se descartan los más antiguos, no los recientes"
        );
    }

    #[test]
    fn redacta_el_valor_pero_deja_constancia_del_campo() {
        let r = redacted_state(r#"{"user":"ana","password":"s3creto","anidado":{"api_key":"k"}}"#);
        assert!(r.contains("ana"));
        assert!(!r.contains("s3creto"), "la contraseña no puede quedar escrita");
        assert!(!r.contains("\"k\""));
        assert_eq!(r.matches("<redactado>").count(), 2);
    }

    #[test]
    fn lo_que_no_es_json_se_resume_sin_inventar() {
        let r = redacted_state("texto suelto");
        assert_eq!(r, "<12 bytes sin estructura>");
    }
}
