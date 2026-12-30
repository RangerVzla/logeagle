// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Vaciado periódico de la cola: encadena, firma y escribe.
//!
//! **Por qué a fichero y no al propio motor de consulta.** Sería natural que la
//! auditoría acabara en un flujo más, consultable desde la interfaz. El
//! problema es de quién depende: si el registro de lo que hace el sistema vive
//! dentro del sistema, quien lo manipule se lleva por delante también su propio
//! rastro, y un fallo del motor deja de auditar justo cuando más interesa saber
//! qué pasó.
//!
//! Escribir a fichero desacopla las dos cosas. El fichero es la fuente, su
//! cadena lo protege, y de ahí lo recoge el mismo recolector que ya lleva el
//! resto de registros al motor. Si el motor cae, la auditoría sigue.
//!
//! Formato NDJSON, una línea por registro, y al cierre de cada bloque una línea
//! más con el eslabón y su firma. Quien verifique después lee el fichero de
//! arriba abajo y comprueba que cada bloque cuadra.

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    auditor::drain,
    chain::Cadena,
    sign::Firmante,
};

/// Cada cuánto se vacía la cola, en segundos.
const INTERVALO_POR_DEFECTO: u64 = 10;

pub struct Publicador {
    directorio: PathBuf,
    cadena: Cadena,
    firmante: Arc<dyn Firmante>,
}

impl Publicador {
    pub fn nuevo(
        directorio: impl AsRef<Path>,
        firmante: Arc<dyn Firmante>,
    ) -> Result<Self, anyhow::Error> {
        let directorio = directorio.as_ref().to_path_buf();
        std::fs::create_dir_all(&directorio)?;
        let cadena = Cadena::abrir(directorio.join("cadena.json"))?;
        Ok(Self {
            directorio,
            cadena,
            firmante,
        })
    }

    /// Fichero del día. Rotar por fecha evita un único fichero creciendo sin
    /// límite y hace trivial saber qué hay que conservar.
    fn fichero_de(&self, dia: &str) -> PathBuf {
        self.directorio.join(format!("auditoria-{dia}.ndjson"))
    }

    /// Vacía la cola una vez. Devuelve cuántos registros escribió.
    ///
    /// Si no hay nada pendiente no escribe ni encadena: un eslabón vacío cada
    /// diez segundos llenaría la cadena de ruido sin aportar nada.
    pub fn publicar_una_vez(&mut self, dia: &str) -> Result<usize, anyhow::Error> {
        let (mensajes, perdidos) = drain();
        if mensajes.is_empty() && perdidos == 0 {
            log::debug!("auditoría: nada pendiente que escribir");
            return Ok(0);
        }

        let mut bloque = String::new();
        for m in &mensajes {
            bloque.push_str(&serde_json::to_string(m)?);
            bloque.push('\n');
        }
        // Si la cola desbordó, el hueco se registra EN EL PROPIO FICHERO. Un
        // vacío mudo en la auditoría es indistinguible de que no pasara nada.
        if perdidos > 0 {
            bloque.push_str(&serde_json::to_string(&serde_json::json!({
                "_logeagle": "perdida",
                "registros_descartados": perdidos,
                "motivo": "la cola de auditoría se desbordó",
            }))?);
            bloque.push('\n');
        }

        let eslabon = self.cadena.encadenar(bloque.as_bytes())?;
        let firma = self.firmante.firmar(eslabon.hash.as_bytes())?;
        let cierre = serde_json::to_string(&serde_json::json!({
            "_logeagle": "eslabon",
            "seq": eslabon.seq,
            "prev_hash": eslabon.prev_hash,
            "hash": eslabon.hash,
            "registros": mensajes.len(),
            "firma": firma,
        }))?;

        let ruta = self.fichero_de(dia);
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ruta)?;
        f.write_all(bloque.as_bytes())?;
        f.write_all(cierre.as_bytes())?;
        f.write_all(b"\n")?;
        // Al disco antes de dar por escrito el bloque: un corte de corriente no
        // puede dejar la cadena apuntando a un contenido que nunca llegó.
        f.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ruta, std::fs::Permissions::from_mode(0o640));
        }
        Ok(mensajes.len())
    }

    /// Bucle de fondo. No termina salvo que el proceso acabe.
    pub async fn correr(mut self, intervalo_segundos: Option<u64>) {
        let intervalo =
            std::time::Duration::from_secs(intervalo_segundos.unwrap_or(INTERVALO_POR_DEFECTO));
        loop {
            tokio::time::sleep(intervalo).await;
            let dia = dia_de_hoy();
            match self.publicar_una_vez(&dia) {
                Ok(0) => {}
                Ok(n) => log::debug!("auditoría: {n} registros escritos"),
                // No se corta el bucle: un fallo de escritura puntual no puede
                // dejar al sistema sin auditar para siempre.
                Err(e) => log::error!("auditoría: no se pudo escribir el bloque: {e}"),
            }
        }
    }
}

/// Arranca el publicador la primera vez que hace falta, y una sola vez.
///
/// **Por qué perezoso y no desde el arranque del servidor.** El inicio del
/// proceso se reparte entre varios runtimes de tokio: el del hilo de trabajos
/// termina con su fase y se lleva por delante lo que se haya lanzado dentro, y
/// el punto del runtime principal donde colocarlo depende del rol con que
/// arranque el nodo. Encenderlo desde la propia capa de auditoría lo deja
/// siempre en el runtime que atiende las peticiones, que vive lo que vive el
/// proceso, y no exige tocar el arranque del núcleo.
pub fn asegurar_arrancado() {
    use std::sync::OnceLock;
    static ARRANCADO: OnceLock<()> = OnceLock::new();
    ARRANCADO.get_or_init(|| {
        let base = std::env::var("ZO_DATA_DIR").unwrap_or_else(|_| "./data".into());
        let dir = Path::new(&base).join("audit");
        let clave = dir.join("firma.key");
        match crate::sign::firmante_por_configuracion(&clave.to_string_lossy())
            .and_then(|f| Publicador::nuevo(&dir, Arc::from(f)))
        {
            Ok(p) => {
                let intervalo = std::env::var("LOGEAGLE_AUDIT_INTERVAL")
                    .ok()
                    .and_then(|v| v.parse().ok());
                log::info!("auditoría de logeagle activa en {}", dir.display());
                tokio::spawn(p.correr(intervalo));
            }
            // Sin auditoría el sistema sigue, pero que quede dicho a gritos:
            // nadie debe creer que está auditando cuando no lo está.
            Err(e) => log::error!("AUDITORÍA DESACTIVADA: no se pudo iniciar el publicador: {e}"),
        }
    });
}

/// Fecha en formato AAAAMMDD a partir del reloj del sistema, sin dependencias
/// de calendario: sólo hace falta para nombrar el fichero del día.
pub fn dia_de_hoy() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let segundos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let dias = segundos / 86_400;
    let (a, m, d) = civil_desde_dias(dias);
    format!("{a:04}{m:02}{d:02}")
}

/// Días desde 1970-01-01 a fecha civil (algoritmo de Howard Hinnant).
fn civil_desde_dias(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auditor::{AuditMessage, CANDADO_COLA, enqueue},
        sign::FirmanteFichero,
    };

    fn dir_temporal(nombre: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "logeagle-pub-{nombre}-{:?}",
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[tokio::test]
    async fn un_bloque_queda_escrito_con_su_eslabon_y_su_firma() {
        let d = dir_temporal("bloque");
        let clave = d.join("clave");
        std::fs::create_dir_all(&d).unwrap();
        let f = Arc::new(FirmanteFichero::abrir(clave.to_string_lossy().to_string()).unwrap());
        let mut p = Publicador::nuevo(&d, f).unwrap();

        let _turno = CANDADO_COLA.lock();
        let _ = drain();
        enqueue(AuditMessage {
            user_email: "ylaya@x".into(),
            ..Default::default()
        })
        .await;

        assert_eq!(p.publicar_una_vez("20261230").unwrap(), 1);
        let texto = std::fs::read_to_string(d.join("auditoria-20261230.ndjson")).unwrap();
        let lineas: Vec<&str> = texto.lines().collect();
        assert_eq!(lineas.len(), 2, "un registro y su línea de eslabón");
        assert!(lineas[0].contains("ylaya@x"));

        let cierre: serde_json::Value = serde_json::from_str(lineas[1]).unwrap();
        assert_eq!(cierre["_logeagle"], "eslabon");
        assert_eq!(cierre["seq"], 1);
        assert!(cierre["firma"]["valor"].as_str().unwrap().len() > 16);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn sin_nada_pendiente_no_se_escribe_ni_se_encadena() {
        let d = dir_temporal("vacio");
        std::fs::create_dir_all(&d).unwrap();
        let f = Arc::new(
            FirmanteFichero::abrir(d.join("clave").to_string_lossy().to_string()).unwrap(),
        );
        let mut p = Publicador::nuevo(&d, f).unwrap();
        let _turno = CANDADO_COLA.lock();
        let _ = drain();
        assert_eq!(p.publicar_una_vez("20261230").unwrap(), 0);
        assert!(
            !d.join("auditoria-20261230.ndjson").exists(),
            "un eslabón vacío cada diez segundos sería ruido"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn la_fecha_del_fichero_se_calcula_bien() {
        // 2026-12-30 = 20817 días desde 1970-01-01
        assert_eq!(civil_desde_dias(20817), (2026, 12, 30));
        assert_eq!(civil_desde_dias(0), (1970, 1, 1));
        // Año bisiesto
        assert_eq!(civil_desde_dias(19782), (2024, 2, 29));
    }
}
