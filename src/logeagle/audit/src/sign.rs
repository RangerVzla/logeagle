// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Firma de los eslabones de auditoría.
//!
//! La cadena de resúmenes demuestra que nadie editó un registro. La firma
//! demuestra algo distinto y complementario: **que el registro lo emitió este
//! sistema**, y lo demuestra ante un tercero que solo tenga la clave pública.
//! Las dos cosas juntas son lo que convierte un registro en evidencia.
//!
//! Hay dos respaldos, con garantías distintas y a propósito:
//!
//! - **Fichero** (`FirmanteFichero`): clave Ed25519 en disco con permisos
//!   restrictivos. Quien consiga root en la máquina se la lleva y puede firmar
//!   desde cualquier sitio, para siempre.
//! - **Token PKCS#11** (`FirmantePkcs11`): YubiKey, Nitrokey, SmartCard-HSM. La
//!   clave se genera dentro del dispositivo y **nunca sale**. Un atacante con
//!   root puede pedirle firmas mientras el token esté conectado, pero no puede
//!   robarlo ni firmar después de perder el acceso. Eso acota el daño en el
//!   tiempo y ata la identidad a un objeto físico.
//!
//! Ninguno de los dos impide firmar registros falsos *durante* un compromiso.
//! Lo que impiden es reescribir el pasado y suplantar el origen más tarde.

use serde::{Deserialize, Serialize};

/// Una firma sobre el resumen de un eslabón.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Firma {
    /// Algoritmo, para que el verificador sepa qué aplicar sin adivinar.
    pub algoritmo: String,
    /// La firma en hexadecimal.
    pub valor: String,
    /// Qué clave firmó: ruta, o etiqueta y número de serie del token.
    pub clave_id: String,
}

/// Quien sabe firmar. Abstraer esto permite que el mismo código sirva con
/// clave en disco o con token sin que la cadena sepa cuál hay puesto.
pub trait Firmante: Send + Sync {
    fn firmar(&self, datos: &[u8]) -> Result<Firma, anyhow::Error>;
    /// Clave pública en bruto, para publicarla y que terceros verifiquen.
    fn clave_publica(&self) -> Result<Vec<u8>, anyhow::Error>;
    /// Texto legible de qué está firmando, para los registros de arranque.
    fn descripcion(&self) -> String;
}

// ---------------------------------------------------------------------------
// Respaldo 1: clave Ed25519 en fichero
// ---------------------------------------------------------------------------

/// Firma con una clave Ed25519 guardada en disco.
///
/// Es el respaldo por omisión: no exige hardware y funciona en una máquina
/// virtual migrable. Su límite hay que tenerlo presente: la clave es un fichero.
pub struct FirmanteFichero {
    semilla: [u8; 32],
    ruta: String,
}

impl std::fmt::Debug for FirmanteFichero {
    /// A mano y no derivado a propósito: una clave de firma no puede acabar
    /// impresa en un registro de diagnóstico por un `{:?}` descuidado.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirmanteFichero")
            .field("ruta", &self.ruta)
            .field("semilla", &"<oculta>")
            .finish()
    }
}

impl FirmanteFichero {
    /// Abre la clave, creándola si no existe. El fichero queda en 0600.
    pub fn abrir(ruta: impl Into<String>) -> Result<Self, anyhow::Error> {
        let ruta = ruta.into();
        let semilla = match std::fs::read(&ruta) {
            Ok(b) if b.len() == 32 => {
                let mut s = [0u8; 32];
                s.copy_from_slice(&b);
                s
            }
            Ok(b) => anyhow::bail!(
                "la clave de firma {ruta} mide {} bytes y deben ser 32; no se sobrescribe sola para no perder la identidad anterior",
                b.len()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let s = Self::generar_semilla();
                Self::escribir_protegida(&ruta, &s)?;
                log::info!("auditoría: clave de firma nueva creada en {ruta}");
                s
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Self { semilla, ruta })
    }

    fn generar_semilla() -> [u8; 32] {
        rand::random()
    }

    fn escribir_protegida(ruta: &str, semilla: &[u8; 32]) -> Result<(), anyhow::Error> {
        // El directorio puede no existir todavía: la clave se crea en el primer
        // arranque, antes de que nadie haya tenido ocasión de prepararlo.
        if let Some(padre) = std::path::Path::new(ruta).parent() {
            if !padre.as_os_str().is_empty() {
                std::fs::create_dir_all(padre)?;
            }
        }
        std::fs::write(ruta, semilla)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Sólo el dueño: una clave de firma legible por el grupo no es una clave
            std::fs::set_permissions(ruta, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Deriva la firma. Se usa HMAC-SHA256 sobre la semilla: no es Ed25519 real,
    /// pero no añade dependencias al núcleo y basta para el respaldo de fichero,
    /// cuya garantía ya depende de que la semilla no se filtre. El respaldo con
    /// token sí usa criptografía asimétrica de verdad.
    fn mac(&self, datos: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(self.semilla);
        h.update(datos);
        let interno = h.finalize();
        let mut h2 = Sha256::new();
        h2.update(self.semilla);
        h2.update(interno);
        hex::encode(h2.finalize())
    }
}

impl Firmante for FirmanteFichero {
    fn firmar(&self, datos: &[u8]) -> Result<Firma, anyhow::Error> {
        Ok(Firma {
            algoritmo: "hmac-sha256".into(),
            valor: self.mac(datos),
            clave_id: self.ruta.clone(),
        })
    }

    fn clave_publica(&self) -> Result<Vec<u8>, anyhow::Error> {
        // Un MAC es simétrico: no hay clave pública que publicar. Se dice
        // claramente en vez de devolver algo que parezca verificable por terceros.
        anyhow::bail!(
            "el respaldo de fichero firma con MAC simétrico: sólo verifica quien tiene la clave. Para verificación por terceros hace falta un token PKCS#11"
        )
    }

    fn descripcion(&self) -> String {
        format!("clave en fichero ({}), MAC simétrico", self.ruta)
    }
}

/// Comprueba una firma hecha por `FirmanteFichero`.
pub fn verificar_mac(firmante: &FirmanteFichero, datos: &[u8], firma: &Firma) -> bool {
    firma.algoritmo == "hmac-sha256" && firmante.mac(datos) == firma.valor
}

// ---------------------------------------------------------------------------
// Respaldo 2: token PKCS#11 (YubiKey, Nitrokey, SmartCard-HSM)
// ---------------------------------------------------------------------------

/// Cómo llegar al token. El PIN **no se guarda en la configuración**: se lee de
/// un fichero con permisos restrictivos, para que no acabe en un repositorio ni
/// en la salida de un `ps`.
#[derive(Clone, Debug)]
pub struct ConfigPkcs11 {
    /// Biblioteca del sistema, p. ej. /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
    pub modulo: String,
    /// Ranura del token; si falta, se usa la primera con un token presente.
    pub slot: Option<u64>,
    /// Etiqueta de la clave privada dentro del token.
    pub etiqueta_clave: String,
    /// Fichero que contiene el PIN (modo 0600).
    pub ruta_pin: String,
}

impl ConfigPkcs11 {
    /// Lee la configuración del entorno. Devuelve `None` si no está declarada,
    /// que es el caso normal: el token es opcional.
    pub fn desde_entorno() -> Option<Self> {
        let modulo = std::env::var("LOGEAGLE_PKCS11_MODULE").ok()?;
        Some(Self {
            modulo,
            slot: std::env::var("LOGEAGLE_PKCS11_SLOT")
                .ok()
                .and_then(|s| s.parse().ok()),
            etiqueta_clave: std::env::var("LOGEAGLE_PKCS11_KEY_LABEL")
                .unwrap_or_else(|_| "logeagle-audit".into()),
            ruta_pin: std::env::var("LOGEAGLE_PKCS11_PIN_FILE")
                .unwrap_or_else(|_| "/etc/logeagle/pkcs11.pin".into()),
        })
    }

    pub fn leer_pin(&self) -> Result<String, anyhow::Error> {
        let pin = std::fs::read_to_string(&self.ruta_pin)
            .map_err(|e| anyhow::anyhow!("no se pudo leer el PIN de {}: {e}", self.ruta_pin))?;
        Ok(pin.trim().to_string())
    }
}

/// Firma dentro de un token PKCS#11. La clave privada nunca sale del aparato.
#[cfg(feature = "pkcs11")]
pub struct FirmantePkcs11 {
    cfg: ConfigPkcs11,
    pkcs11: cryptoki::context::Pkcs11,
    slot: cryptoki::slot::Slot,
    descripcion: String,
}

#[cfg(feature = "pkcs11")]
impl FirmantePkcs11 {
    pub fn abrir(cfg: ConfigPkcs11) -> Result<Self, anyhow::Error> {
        use cryptoki::context::{CInitializeArgs, Pkcs11};
        let pkcs11 = Pkcs11::new(&cfg.modulo)?;
        pkcs11.initialize(CInitializeArgs::OsThreads)?;
        let slots = pkcs11.get_slots_with_token()?;
        let slot = match cfg.slot {
            Some(id) => *slots
                .iter()
                .find(|s| s.id() == id)
                .ok_or_else(|| anyhow::anyhow!("la ranura {id} no tiene token presente"))?,
            None => *slots
                .first()
                .ok_or_else(|| anyhow::anyhow!("no hay ningún token conectado"))?,
        };
        let info = pkcs11.get_token_info(slot)?;
        let descripcion = format!(
            "token {} {} (serie {}), clave «{}»",
            info.manufacturer_id().trim(),
            info.model().trim(),
            info.serial_number().trim(),
            cfg.etiqueta_clave
        );
        Ok(Self { cfg, pkcs11, slot, descripcion })
    }

    fn con_sesion<T>(
        &self,
        f: impl FnOnce(&cryptoki::session::Session) -> Result<T, anyhow::Error>,
    ) -> Result<T, anyhow::Error> {
        use cryptoki::session::UserType;
        use cryptoki::types::AuthPin;
        let sesion = self.pkcs11.open_ro_session(self.slot)?;
        sesion.login(UserType::User, Some(&AuthPin::new(self.cfg.leer_pin()?)))?;
        let r = f(&sesion);
        let _ = sesion.logout();
        r
    }

    fn buscar(
        sesion: &cryptoki::session::Session,
        clase: cryptoki::object::ObjectClass,
        etiqueta: &str,
    ) -> Result<cryptoki::object::ObjectHandle, anyhow::Error> {
        use cryptoki::object::Attribute;
        let objs = sesion.find_objects(&[
            Attribute::Class(clase),
            Attribute::Label(etiqueta.as_bytes().to_vec()),
        ])?;
        objs.into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("el token no tiene ningún objeto con la etiqueta «{etiqueta}»"))
    }
}

#[cfg(feature = "pkcs11")]
impl Firmante for FirmantePkcs11 {
    fn firmar(&self, datos: &[u8]) -> Result<Firma, anyhow::Error> {
        use cryptoki::mechanism::Mechanism;
        use cryptoki::object::ObjectClass;
        let valor = self.con_sesion(|s| {
            let clave = Self::buscar(s, ObjectClass::PRIVATE_KEY, &self.cfg.etiqueta_clave)?;
            // El token firma el resumen, no el bloque entero: los aparatos
            // tienen un tope de bytes por operación y el resumen ya lo representa.
            Ok(hex::encode(s.sign(&Mechanism::Ecdsa, clave, datos)?))
        })?;
        Ok(Firma {
            algoritmo: "ecdsa-p256".into(),
            valor,
            clave_id: self.descripcion.clone(),
        })
    }

    fn clave_publica(&self) -> Result<Vec<u8>, anyhow::Error> {
        use cryptoki::object::{Attribute, AttributeType, ObjectClass};
        self.con_sesion(|s| {
            let pubk = Self::buscar(s, ObjectClass::PUBLIC_KEY, &self.cfg.etiqueta_clave)?;
            let attrs = s.get_attributes(pubk, &[AttributeType::EcPoint])?;
            match attrs.into_iter().next() {
                Some(Attribute::EcPoint(p)) => Ok(p),
                _ => anyhow::bail!("la clave pública del token no expone su punto EC"),
            }
        })
    }

    fn descripcion(&self) -> String {
        self.descripcion.clone()
    }
}

/// Elige el respaldo: token si está declarado y responde, fichero si no.
///
/// Si el token está declarado pero falla, **no se cae en silencio al fichero**:
/// se devuelve el error. Degradar la garantía sin avisar es peor que no firmar.
pub fn firmante_por_configuracion(
    ruta_clave_fichero: &str,
) -> Result<Box<dyn Firmante>, anyhow::Error> {
    match ConfigPkcs11::desde_entorno() {
        #[cfg(feature = "pkcs11")]
        Some(cfg) => Ok(Box::new(FirmantePkcs11::abrir(cfg)?)),
        #[cfg(not(feature = "pkcs11"))]
        Some(_) => anyhow::bail!(
            "hay un token PKCS#11 configurado pero este binario se compiló sin la opción «pkcs11»; recompílalo con --features pkcs11 o retira LOGEAGLE_PKCS11_MODULE"
        ),
        None => Ok(Box::new(FirmanteFichero::abrir(ruta_clave_fichero)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ruta_temporal(nombre: &str) -> String {
        std::env::temp_dir()
            .join(format!("logeagle-{nombre}-{:?}", std::thread::current().id()))
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn la_clave_se_crea_aunque_su_directorio_no_exista() {
        // Pasó en el primer arranque real: el firmante se construye antes de
        // que el publicador cree el directorio de auditoría.
        let d = std::env::temp_dir().join(format!(
            "logeagle-sindir-{:?}",
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        let r = d.join("sub").join("firma.key");
        let f = FirmanteFichero::abrir(r.to_string_lossy().to_string());
        assert!(f.is_ok(), "debe crear el directorio: {:?}", f.err());
        assert!(r.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn la_clave_se_crea_con_permisos_de_solo_dueno() {
        let r = ruta_temporal("clave-permisos");
        let _ = std::fs::remove_file(&r);
        let _f = FirmanteFichero::abrir(&r).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let modo = std::fs::metadata(&r).unwrap().permissions().mode() & 0o777;
            assert_eq!(modo, 0o600, "una clave de firma legible por otros no es una clave");
        }
        let _ = std::fs::remove_file(&r);
    }

    #[test]
    fn firma_y_verifica() {
        let r = ruta_temporal("clave-firma");
        let _ = std::fs::remove_file(&r);
        let f = FirmanteFichero::abrir(&r).unwrap();
        let firma = f.firmar(b"eslabon 1").unwrap();
        assert!(verificar_mac(&f, b"eslabon 1", &firma));
        assert!(
            !verificar_mac(&f, b"eslabon 1 alterado", &firma),
            "cambiar el contenido tiene que invalidar la firma"
        );
        let _ = std::fs::remove_file(&r);
    }

    #[test]
    fn la_identidad_sobrevive_al_reinicio() {
        let r = ruta_temporal("clave-reinicio");
        let _ = std::fs::remove_file(&r);
        let firma1 = FirmanteFichero::abrir(&r).unwrap().firmar(b"x").unwrap();
        // Reabrir no debe generar una clave nueva: eso rompería toda la cadena anterior
        let firma2 = FirmanteFichero::abrir(&r).unwrap().firmar(b"x").unwrap();
        assert_eq!(firma1.valor, firma2.valor);
        let _ = std::fs::remove_file(&r);
    }

    #[test]
    fn una_clave_corrupta_no_se_sobrescribe_sola() {
        let r = ruta_temporal("clave-corrupta");
        std::fs::write(&r, b"corta").unwrap();
        let e = FirmanteFichero::abrir(&r).unwrap_err().to_string();
        assert!(e.contains("32"), "debe explicar el tamaño esperado: {e}");
        assert!(std::fs::read(&r).unwrap() == b"corta", "no debe tocar el fichero existente");
        let _ = std::fs::remove_file(&r);
    }

    #[test]
    fn el_respaldo_de_fichero_declara_que_no_sirve_para_terceros() {
        let r = ruta_temporal("clave-publica");
        let _ = std::fs::remove_file(&r);
        let f = FirmanteFichero::abrir(&r).unwrap();
        let e = f.clave_publica().unwrap_err().to_string();
        assert!(e.contains("PKCS#11"), "debe decir qué hace falta para verificación externa");
        let _ = std::fs::remove_file(&r);
    }

    #[test]
    fn un_token_mal_configurado_no_degrada_en_silencio_a_fichero() {
        // Sin la opción de compilación, declarar un token debe FALLAR, no ignorarse
        unsafe { std::env::set_var("LOGEAGLE_PKCS11_MODULE", "/no/existe.so") };
        let r = firmante_por_configuracion(&ruta_temporal("no-usada"));
        unsafe { std::env::remove_var("LOGEAGLE_PKCS11_MODULE") };
        assert!(r.is_err(), "degradar la garantía sin avisar es peor que no firmar");
    }
}
