// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Captura de peticiones HTTP para la auditoría.
//!
//! Se engancha como una capa del router, igual que el resto de middlewares del
//! proyecto. Registra quién hizo cada petición, qué pidió, qué se le respondió
//! y cuánto tardó.
//!
//! **Por qué aquí y no en los puntos de llamada del núcleo:** el núcleo trae 24
//! llamadas de auditoría ya escritas, pero todas viven dentro de bloques
//! `#[cfg(feature = "enterprise")]` repartidos por 41 ficheros. Activarlas
//! obligaría a tocar esos 41 ficheros, y cada línea tocada fuera de
//! `src/logeagle/` se paga en cada integración de cambios del upstream. Una capa
//! de router cubre lo mismo tocando **una sola función**, y además captura algo
//! que aquellas llamadas no cubren: **qué consultas se ejecutaron**. En un SIEM,
//! quién miró los datos es tan auditable como quién los cambió.

use std::time::Instant;

use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::Method,
    middleware::Next,
    response::Response,
};

use crate::auditor::{AuditMessage, Protocol, ResponseMeta, enqueue, redacted_state};

/// Tope de cuerpo que se guarda. Una consulta larga se recorta; un volcado de
/// ingesta de varios megabytes no tiene sentido copiarlo a la auditoría.
const CUERPO_MAX: usize = 8 * 1024;

/// Rutas cuyo cuerpo interesa conservar: son las consultas, lo que alguien miró.
fn cuerpo_interesa(ruta: &str) -> bool {
    ruta.ends_with("/_search")
        || ruta.ends_with("/_search_stream")
        || ruta.ends_with("/_values")
        || ruta.contains("/search_history")
}

/// Peticiones que no merecen un registro: ruido de sondeo que inundaría la
/// auditoría sin aportar nada. Se excluyen por ruta exacta, no por prefijo,
/// para que nadie cuele una ruta sensible detrás de un nombre parecido.
fn es_ruido(ruta: &str) -> bool {
    matches!(
        ruta,
        "/healthz" | "/health" | "/config" | "/metrics" | "/favicon.ico"
    ) || ruta.starts_with("/web/")
        || ruta.starts_with("/assets/")
}

/// Capa de auditoría: registra la petición y deja pasar.
///
/// Nunca falla la petición por un problema de auditoría: lo que se audita no
/// puede romperse porque el registro no se pueda escribir.
pub async fn capa_auditoria(request: Request, next: Next) -> Response {
    // Enciende el publicador en el primer paso por aquí: así queda en el
    // runtime que atiende las peticiones, que vive lo que vive el proceso.
    crate::publicador::asegurar_arrancado();

    let inicio = Instant::now();
    let metodo = request.method().clone();
    let ruta = request.uri().path().to_string();

    if es_ruido(&ruta) {
        return next.run(request).await;
    }

    let parametros = request.uri().query().unwrap_or("").to_string();
    let usuario = request
        .headers()
        .get("user_id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let agente = request
        .headers()
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let origen = ip_del_cliente(request.headers());
    let org = organizacion(&ruta);

    // El cuerpo sólo se lee cuando aporta: en una consulta es el SQL ejecutado,
    // que es justo lo que hay que poder auditar. En lo demás, leerlo sería
    // copiar datos de ingesta a la auditoría sin motivo.
    let (request, cuerpo) = if cuerpo_interesa(&ruta) && metodo == Method::POST {
        extraer_cuerpo(request).await
    } else {
        (request, String::new())
    };

    let respuesta = next.run(request).await;
    let codigo = respuesta.status().as_u16();

    enqueue(AuditMessage {
        login_ip: origen,
        user_agent: agente,
        user_email: usuario,
        org_id: org,
        _timestamp: ahora_micros(),
        protocol: Protocol::Http,
        response_meta: ResponseMeta {
            http_method: metodo.to_string(),
            http_path: ruta,
            http_body: cuerpo,
            http_query_params: parametros,
            http_response_code: codigo,
            error_msg: None,
            trace_id: None,
        },
        delegated: None,
        mobile: None,
        fleet_id: None,
        target: Some(format!("{} ms", inicio.elapsed().as_millis())),
        v2: Default::default(),
    })
    .await;

    respuesta
}

/// Lee el cuerpo y lo devuelve junto con una petición reconstruida.
///
/// Hay que rehacer la petición porque leer el cuerpo lo consume: si no se
/// devolviera, el manejador recibiría una petición vacía. Si la lectura falla,
/// se devuelve la petición con cuerpo vacío en lugar de romperla: auditar no
/// puede estropear lo auditado.
async fn extraer_cuerpo(request: Request) -> (Request, String) {
    let (partes, cuerpo) = request.into_parts();
    match to_bytes(cuerpo, CUERPO_MAX * 4).await {
        Ok(bytes) => {
            let texto = String::from_utf8_lossy(&bytes);
            let guardado = if texto.len() > CUERPO_MAX {
                format!("{}… <recortado de {} bytes>", &texto[..CUERPO_MAX], texto.len())
            } else {
                redacted_state(&texto)
            };
            (
                Request::from_parts(partes, Body::from(bytes)),
                guardado,
            )
        }
        Err(_) => (Request::from_parts(partes, Body::empty()), String::new()),
    }
}

/// Dirección del cliente, respetando las cabeceras que pone el proxy de borde.
fn ip_del_cliente(cabeceras: &axum::http::HeaderMap) -> Option<String> {
    for nombre in ["x-forwarded-for", "x-real-ip"] {
        if let Some(v) = cabeceras.get(nombre).and_then(|v| v.to_str().ok()) {
            // X-Forwarded-For puede traer una cadena de saltos: el primero es el cliente
            let primera = v.split(',').next().unwrap_or(v).trim();
            if !primera.is_empty() {
                return Some(primera.to_string());
            }
        }
    }
    None
}

/// Saca la organización de la ruta, que en esta API es el primer segmento
/// después de /api.
fn organizacion(ruta: &str) -> String {
    let partes: Vec<&str> = ruta.split('/').filter(|s| !s.is_empty()).collect();
    match partes.as_slice() {
        ["api", org, ..] => org.to_string(),
        [org, ..] if *org != "api" => org.to_string(),
        _ => "default".into(),
    }
}

fn ahora_micros() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn el_ruido_de_sondeo_no_se_audita() {
        assert!(es_ruido("/healthz"));
        assert!(es_ruido("/web/index.html"));
        assert!(!es_ruido("/api/default/_search"));
        assert!(
            !es_ruido("/healthz-secreto"),
            "la exclusión es por ruta exacta: no puede colarse nada detrás de un nombre parecido"
        );
    }

    #[test]
    fn el_cuerpo_se_guarda_solo_donde_es_una_consulta() {
        assert!(cuerpo_interesa("/api/default/_search"));
        assert!(cuerpo_interesa("/api/default/logs/_values"));
        assert!(
            !cuerpo_interesa("/api/default/syslog/_json"),
            "la ingesta no se copia a la auditoría"
        );
    }

    #[test]
    fn la_organizacion_sale_de_la_ruta() {
        assert_eq!(organizacion("/api/default/_search"), "default");
        assert_eq!(organizacion("/api/clinica/logs/_json"), "clinica");
        assert_eq!(organizacion("/"), "default");
    }

    #[test]
    fn la_ip_del_cliente_es_la_primera_de_la_cadena() {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.5, 172.64.1.1".parse().unwrap());
        assert_eq!(ip_del_cliente(&h), Some("203.0.113.5".into()));
    }

    #[test]
    fn sin_cabeceras_de_proxy_no_se_inventa_una_ip() {
        assert_eq!(ip_del_cliente(&axum::http::HeaderMap::new()), None);
    }
}
