// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Anclaje externo del último eslabón.
//!
//! Es la pieza que convierte la cadena en prueba. Una cadena de resúmenes
//! guardada sólo en esta máquina detecta una edición puntual, pero **no una
//! reescritura completa**: quien tenga root puede rehacer todos los registros y
//! recalcular la cadena entera, que quedará internamente coherente.
//!
//! Lo que cierra ese hueco no es criptografía más cara, es sacar el resumen de
//! aquí. Si cada día el último eslabón queda registrado en un sitio que el
//! atacante no controla, reescribir el pasado contradice ese anclaje y se nota.
//!
//! Hay tres anclas, **todas opcionales y combinables**. Cada una se activa sola
//! si su configuración está presente; ninguna excluye a las demás, y usar varias
//! es lo razonable: son baratas y fallan por motivos distintos.
//!
//! | Ancla | Qué aporta | Qué hace falta |
//! |---|---|---|
//! | Repositorio externo | historial con fechas de servidor, fácil de auditar | credenciales distintas de las de este equipo |
//! | Correo externo | marca de tiempo de un tercero, buzón fuera de la red | una dirección y un comando de envío |
//! | Sello RFC 3161 | prueba verificable por cualquiera sin confiar en ti | una autoridad de sellado |
//!
//! **Un fallo al anclar no detiene la auditoría.** A diferencia de la firma —donde
//! un token declarado que no responde aborta el arranque—, aquí degradar es
//! correcto: que un servicio externo esté caído no puede dejar al sistema sin
//! registrar. Lo que sí hace es dejar constancia del fallo y seguir con las demás.

use serde::{Deserialize, Serialize};

/// Prueba de que un resumen quedó registrado fuera de esta máquina.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constancia {
    /// Qué ancla la produjo.
    pub ancla: String,
    /// Dónde mirar para comprobarla: identificador de commit, del mensaje, o
    /// ruta del fichero de sello.
    pub referencia: String,
    /// Cuándo, en microsegundos.
    pub momento: i64,
}

/// Un sitio fuera de esta máquina donde dejar constancia de un resumen.
pub trait Ancla: Send + Sync {
    fn nombre(&self) -> &'static str;
    /// Registra `resumen` fuera. `etiqueta` describe qué se ancla (número de
    /// eslabón, fecha) para que la constancia sea legible por una persona.
    fn anclar(&self, resumen: &str, etiqueta: &str) -> Result<Constancia, anyhow::Error>;
}

fn ahora_micros() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 1. Repositorio externo
// ---------------------------------------------------------------------------

/// Añade una línea a un fichero de un repositorio y la publica.
///
/// El historial queda con las fechas del servidor remoto, que no se pueden
/// reescribir desde aquí sin credenciales distintas de las de este equipo. Es
/// el más barato de montar y el más cómodo de revisar meses después.
pub struct AnclaRepositorio {
    /// Clon local del repositorio dedicado al anclaje.
    pub ruta: String,
    /// Fichero donde se acumulan las líneas.
    pub fichero: String,
    pub rama: String,
    pub remoto: String,
}

impl AnclaRepositorio {
    /// `LOGEAGLE_ANCHOR_GIT_PATH` activa esta ancla; el resto tiene valores por defecto.
    pub fn desde_entorno() -> Option<Self> {
        Some(Self {
            ruta: std::env::var("LOGEAGLE_ANCHOR_GIT_PATH").ok()?,
            fichero: std::env::var("LOGEAGLE_ANCHOR_GIT_FILE")
                .unwrap_or_else(|_| "anclajes.txt".into()),
            rama: std::env::var("LOGEAGLE_ANCHOR_GIT_BRANCH").unwrap_or_else(|_| "main".into()),
            remoto: std::env::var("LOGEAGLE_ANCHOR_GIT_REMOTE").unwrap_or_else(|_| "origin".into()),
        })
    }

    fn git(&self, args: &[&str]) -> Result<String, anyhow::Error> {
        let salida = std::process::Command::new("git")
            .arg("-C")
            .arg(&self.ruta)
            .args(args)
            .output()?;
        if !salida.status.success() {
            anyhow::bail!(
                "git {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&salida.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&salida.stdout).trim().to_string())
    }
}

impl Ancla for AnclaRepositorio {
    fn nombre(&self) -> &'static str {
        "repositorio"
    }

    fn anclar(&self, resumen: &str, etiqueta: &str) -> Result<Constancia, anyhow::Error> {
        use std::io::Write;
        let destino = std::path::Path::new(&self.ruta).join(&self.fichero);
        let linea = format!("{etiqueta} {resumen}\n");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&destino)?;
        f.write_all(linea.as_bytes())?;
        drop(f);

        self.git(&["add", &self.fichero])?;
        self.git(&["commit", "-m", &format!("anclaje {etiqueta}")])?;
        // El empuje es lo que de verdad ancla: hasta aquí todo sigue siendo local
        // y un atacante con root podría rehacerlo.
        self.git(&["push", &self.remoto, &self.rama])?;
        let commit = self.git(&["rev-parse", "HEAD"])?;
        Ok(Constancia {
            ancla: self.nombre().into(),
            referencia: commit,
            momento: ahora_micros(),
        })
    }
}

// ---------------------------------------------------------------------------
// 2. Correo externo
// ---------------------------------------------------------------------------

/// Envía el resumen por correo a una dirección fuera del parque.
///
/// La marca de tiempo la pone el servidor de destino y el mensaje queda en un
/// buzón que no está en esta red. Se delega en un comando del sistema en lugar
/// de hablar SMTP: así funciona con lo que ya haya configurado (`sendmail`,
/// `msmtp`, `mail`) sin añadir dependencias ni otra credencial que guardar.
pub struct AnclaCorreo {
    pub destino: String,
    /// Comando de envío. Recibe el mensaje por la entrada estándar y el asunto
    /// como argumento, al estilo de `mail -s`.
    pub comando: String,
}

impl AnclaCorreo {
    /// `LOGEAGLE_ANCHOR_MAIL_TO` activa esta ancla.
    pub fn desde_entorno() -> Option<Self> {
        Some(Self {
            destino: std::env::var("LOGEAGLE_ANCHOR_MAIL_TO").ok()?,
            comando: std::env::var("LOGEAGLE_ANCHOR_MAIL_CMD")
                .unwrap_or_else(|_| "/usr/bin/mail".into()),
        })
    }
}

impl Ancla for AnclaCorreo {
    fn nombre(&self) -> &'static str {
        "correo"
    }

    fn anclar(&self, resumen: &str, etiqueta: &str) -> Result<Constancia, anyhow::Error> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let asunto = format!("logeagle anclaje {etiqueta}");
        let mut hijo = Command::new(&self.comando)
            .arg("-s")
            .arg(&asunto)
            .arg(&self.destino)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        hijo.stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("no se pudo escribir al comando de correo"))?
            .write_all(
                format!(
                    "Resumen del último eslabón de auditoría de logeagle.\n\n\
                     eslabón: {etiqueta}\nresumen:  {resumen}\n\n\
                     Conservar este mensaje: sirve para demostrar que ese resumen\n\
                     existía en esta fecha.\n"
                )
                .as_bytes(),
            )?;
        let salida = hijo.wait_with_output()?;
        if !salida.status.success() {
            anyhow::bail!(
                "el comando de correo falló: {}",
                String::from_utf8_lossy(&salida.stderr).trim()
            );
        }
        Ok(Constancia {
            ancla: self.nombre().into(),
            referencia: format!("{} <{}>", asunto, self.destino),
            momento: ahora_micros(),
        })
    }
}

// ---------------------------------------------------------------------------
// 3. Sello de tiempo RFC 3161
// ---------------------------------------------------------------------------

/// Pide a una autoridad de sellado una prueba de que el resumen existía ahora.
///
/// Es el único de los tres que produce algo **verificable por cualquiera sin
/// confiar en nosotros**: la autoridad firma la pareja (resumen, fecha). Es lo
/// que se querría si el registro tiene que sostenerse ante alguien externo.
pub struct AnclaSelloTiempo {
    /// URL de la autoridad, p. ej. https://freetsa.org/tsr
    pub url: String,
    /// Dónde se guardan los sellos recibidos.
    pub directorio: String,
}

impl AnclaSelloTiempo {
    /// `LOGEAGLE_ANCHOR_TSA_URL` activa esta ancla.
    pub fn desde_entorno() -> Option<Self> {
        Some(Self {
            url: std::env::var("LOGEAGLE_ANCHOR_TSA_URL").ok()?,
            directorio: std::env::var("LOGEAGLE_ANCHOR_TSA_DIR")
                .unwrap_or_else(|_| "/var/lib/logeagle/sellos".into()),
        })
    }
}

/// Codifica una longitud en DER.
fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let bytes = n.to_be_bytes();
        let significativos: Vec<u8> = bytes.iter().copied().skip_while(|&b| b == 0).collect();
        let mut v = vec![0x80 | significativos.len() as u8];
        v.extend(significativos);
        v
    }
}

fn der_seq(contenido: Vec<u8>) -> Vec<u8> {
    let mut v = vec![0x30];
    v.extend(der_len(contenido.len()));
    v.extend(contenido);
    v
}

/// Construye la petición de sellado (TimeStampReq) para un resumen SHA-256.
///
/// Se arma a mano porque la estructura es pequeña y fija, y así no hace falta
/// ni una biblioteca ASN.1 ni depender del binario `openssl` en tiempo de
/// ejecución. La respuesta se guarda tal cual: verificarla sí es trabajo de
/// `openssl ts -verify`, que es lo que usaría un tercero.
pub fn peticion_sello(resumen_sha256: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
    anyhow::ensure!(
        resumen_sha256.len() == 32,
        "un resumen SHA-256 mide 32 bytes, llegaron {}",
        resumen_sha256.len()
    );
    // AlgorithmIdentifier ::= SEQUENCE { OID sha256, NULL }
    let oid_sha256 = vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let mut alg = oid_sha256;
    alg.extend([0x05, 0x00]); // NULL
    let alg = der_seq(alg);

    // MessageImprint ::= SEQUENCE { hashAlgorithm, hashedMessage OCTET STRING }
    let mut imprint = alg;
    imprint.push(0x04); // OCTET STRING
    imprint.extend(der_len(32));
    imprint.extend(resumen_sha256);
    let imprint = der_seq(imprint);

    // TimeStampReq ::= SEQUENCE { version INTEGER 1, messageImprint, certReq BOOLEAN TRUE }
    let mut req = vec![0x02, 0x01, 0x01]; // INTEGER 1
    req.extend(imprint);
    req.extend([0x01, 0x01, 0xFF]); // certReq TRUE: pedir el certificado para poder verificar
    Ok(der_seq(req))
}

impl Ancla for AnclaSelloTiempo {
    fn nombre(&self) -> &'static str {
        "sello-rfc3161"
    }

    fn anclar(&self, resumen: &str, etiqueta: &str) -> Result<Constancia, anyhow::Error> {
        let bytes = hex::decode(resumen)
            .map_err(|e| anyhow::anyhow!("el resumen no es hexadecimal válido: {e}"))?;
        let peticion = peticion_sello(&bytes)?;

        let cliente = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        let resp = cliente
            .post(&self.url)
            .header("Content-Type", "application/timestamp-query")
            .body(peticion)
            .send()?;
        anyhow::ensure!(
            resp.status().is_success(),
            "la autoridad de sellado respondió {}",
            resp.status()
        );
        let sello = resp.bytes()?;

        std::fs::create_dir_all(&self.directorio)?;
        let destino = std::path::Path::new(&self.directorio).join(format!("{etiqueta}.tsr"));
        std::fs::write(&destino, &sello)?;
        Ok(Constancia {
            ancla: self.nombre().into(),
            referencia: destino.to_string_lossy().into_owned(),
            momento: ahora_micros(),
        })
    }
}

// ---------------------------------------------------------------------------
// Conjunto
// ---------------------------------------------------------------------------

/// Las anclas configuradas. Ninguna es obligatoria y se pueden usar todas.
pub struct Anclas(Vec<Box<dyn Ancla>>);

impl Anclas {
    /// Reúne las que estén configuradas por entorno. Puede quedar vacío: el
    /// anclaje es opcional, aunque sin él la cadena protege bastante menos.
    pub fn desde_entorno() -> Self {
        let mut v: Vec<Box<dyn Ancla>> = Vec::new();
        if let Some(a) = AnclaRepositorio::desde_entorno() {
            v.push(Box::new(a));
        }
        if let Some(a) = AnclaCorreo::desde_entorno() {
            v.push(Box::new(a));
        }
        if let Some(a) = AnclaSelloTiempo::desde_entorno() {
            v.push(Box::new(a));
        }
        Self(v)
    }

    pub fn nuevo(anclas: Vec<Box<dyn Ancla>>) -> Self {
        Self(anclas)
    }

    pub fn esta_vacio(&self) -> bool {
        self.0.is_empty()
    }

    pub fn nombres(&self) -> Vec<&'static str> {
        self.0.iter().map(|a| a.nombre()).collect()
    }

    /// Ancla en todas. Devuelve las constancias obtenidas y los fallos.
    ///
    /// Que una falle no impide a las demás ni detiene la auditoría: un servicio
    /// externo caído no puede dejar al sistema sin registrar. El fallo se
    /// devuelve para que quede anotado, nunca se traga.
    pub fn anclar_en_todas(
        &self,
        resumen: &str,
        etiqueta: &str,
    ) -> (Vec<Constancia>, Vec<(&'static str, String)>) {
        let mut ok = Vec::new();
        let mut fallos = Vec::new();
        for a in &self.0 {
            match a.anclar(resumen, etiqueta) {
                Ok(c) => ok.push(c),
                Err(e) => {
                    log::warn!("anclaje en «{}» falló: {e}", a.nombre());
                    fallos.push((a.nombre(), e.to_string()));
                }
            }
        }
        (ok, fallos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct AnclaFalsa {
        falla: bool,
    }
    impl Ancla for AnclaFalsa {
        fn nombre(&self) -> &'static str {
            "falsa"
        }
        fn anclar(&self, resumen: &str, _e: &str) -> Result<Constancia, anyhow::Error> {
            if self.falla {
                anyhow::bail!("sin red");
            }
            Ok(Constancia {
                ancla: "falsa".into(),
                referencia: resumen.into(),
                momento: 1,
            })
        }
    }

    #[test]
    fn una_ancla_caida_no_impide_las_demas() {
        let anclas = Anclas::nuevo(vec![
            Box::new(AnclaFalsa { falla: true }),
            Box::new(AnclaFalsa { falla: false }),
        ]);
        let (ok, fallos) = anclas.anclar_en_todas("abc", "1");
        assert_eq!(ok.len(), 1, "la que funciona tiene que anclar igual");
        assert_eq!(fallos.len(), 1, "el fallo tiene que quedar anotado, no tragarse");
        assert!(fallos[0].1.contains("sin red"));
    }

    #[test]
    fn sin_configuracion_no_hay_anclas_pero_no_revienta() {
        for v in [
            "LOGEAGLE_ANCHOR_GIT_PATH",
            "LOGEAGLE_ANCHOR_MAIL_TO",
            "LOGEAGLE_ANCHOR_TSA_URL",
        ] {
            unsafe { std::env::remove_var(v) };
        }
        let a = Anclas::desde_entorno();
        assert!(a.esta_vacio());
        let (ok, fallos) = a.anclar_en_todas("abc", "1");
        assert!(ok.is_empty() && fallos.is_empty());
    }

    #[test]
    fn la_peticion_de_sello_tiene_la_forma_que_espera_una_autoridad() {
        let resumen = [0xABu8; 32];
        let req = peticion_sello(&resumen).unwrap();
        assert_eq!(req[0], 0x30, "TimeStampReq es un SEQUENCE");
        assert_eq!(&req[2..5], &[0x02, 0x01, 0x01], "versión 1");
        // El OID de SHA-256 tiene que aparecer tal cual
        let oid = [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        assert!(
            req.windows(oid.len()).any(|w| w == oid),
            "falta el identificador de SHA-256"
        );
        assert_eq!(&req[req.len() - 3..], &[0x01, 0x01, 0xFF], "certReq TRUE");
        assert!(
            req.windows(32).any(|w| w == resumen),
            "el resumen debe viajar íntegro"
        );
    }

    #[test]
    fn un_resumen_de_otro_tamano_se_rechaza_antes_de_salir_a_la_red() {
        let e = peticion_sello(&[0u8; 20]).unwrap_err().to_string();
        assert!(e.contains("32"), "debe decir el tamaño esperado: {e}");
    }

    #[test]
    fn las_longitudes_der_largas_se_codifican_bien() {
        assert_eq!(der_len(0x7F), vec![0x7F]);
        assert_eq!(der_len(0x80), vec![0x81, 0x80]);
        assert_eq!(der_len(300), vec![0x82, 0x01, 0x2C]);
    }
}
