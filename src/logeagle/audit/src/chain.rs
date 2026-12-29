// Copyright 2026 logeagle — AGPL-3.0 (ver lib.rs)

//! Cadena de integridad de la auditoría.
//!
//! Cada bloque publicado lleva el resumen del anterior. Alterar o eliminar un
//! registro antiguo rompe el eslabón y la verificación lo señala: no impide la
//! manipulación —nada en el propio equipo puede—, pero la hace **evidente**, que
//! es lo que convierte un registro en prueba.
//!
//! El estado vive en disco porque tiene que sobrevivir a un reinicio: si la
//! cadena empezara de cero en cada arranque, bastaría reiniciar para borrar el
//! pasado sin dejar rastro.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Eslabón: resume un bloque y lo ata al anterior.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eslabon {
    /// Número de bloque, consecutivo desde el primero.
    pub seq: u64,
    /// Resumen del eslabón anterior. Vacío sólo en el primero.
    pub prev_hash: String,
    /// Resumen de este bloque.
    pub hash: String,
    /// Cuántos registros resume.
    pub registros: usize,
}

/// Estado persistente de la cadena.
pub struct Cadena {
    ruta: PathBuf,
    ultimo: Eslabon,
}

impl Cadena {
    /// Abre la cadena, continuando la que hubiera en disco.
    pub fn abrir(ruta: impl AsRef<Path>) -> Result<Self, anyhow::Error> {
        let ruta = ruta.as_ref().to_path_buf();
        let ultimo = match std::fs::read_to_string(&ruta) {
            Ok(s) => serde_json::from_str(&s)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Eslabon::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self { ruta, ultimo })
    }

    /// Encadena un bloque y devuelve su eslabón.
    pub fn encadenar(&mut self, contenido: &[u8]) -> Result<Eslabon, anyhow::Error> {
        let seq = self.ultimo.seq + 1;
        let mut h = Sha256::new();
        h.update(seq.to_be_bytes());
        h.update(self.ultimo.hash.as_bytes());
        h.update(contenido);
        let eslabon = Eslabon {
            seq,
            prev_hash: self.ultimo.hash.clone(),
            hash: hex::encode(h.finalize()),
            registros: 0,
        };
        // Se persiste ANTES de devolverlo: si el proceso muere entre medias,
        // es preferible un eslabón de más (detectable) que uno de menos (invisible).
        let tmp = self.ruta.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string(&eslabon)?)?;
        std::fs::rename(&tmp, &self.ruta)?;
        self.ultimo = eslabon.clone();
        Ok(eslabon)
    }

    pub fn ultimo(&self) -> &Eslabon {
        &self.ultimo
    }
}

/// Resume un bloque igual que lo haría la cadena, para verificar después.
pub fn resumen(seq: u64, prev_hash: &str, contenido: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(seq.to_be_bytes());
    h.update(prev_hash.as_bytes());
    h.update(contenido);
    hex::encode(h.finalize())
}

/// Recorre una secuencia de eslabones con su contenido y devuelve el primero
/// que no cuadra. `None` significa cadena íntegra.
pub fn verificar(bloques: &[(Eslabon, Vec<u8>)]) -> Option<Fallo> {
    let mut esperado_prev = String::new();
    let mut esperado_seq = 1u64;
    for (es, contenido) in bloques {
        if es.seq != esperado_seq {
            return Some(Fallo::SecuenciaRota {
                esperada: esperado_seq,
                encontrada: es.seq,
            });
        }
        if es.prev_hash != esperado_prev {
            return Some(Fallo::EslabonSuelto { seq: es.seq });
        }
        if resumen(es.seq, &es.prev_hash, contenido) != es.hash {
            return Some(Fallo::ContenidoAlterado { seq: es.seq });
        }
        esperado_prev = es.hash.clone();
        esperado_seq += 1;
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
pub enum Fallo {
    /// Falta un bloque entero: alguien borró registros.
    SecuenciaRota { esperada: u64, encontrada: u64 },
    /// El bloque no apunta a su antecesor: se reordenó o se insertó algo.
    EslabonSuelto { seq: u64 },
    /// El contenido no coincide con su resumen: se editó un registro.
    ContenidoAlterado { seq: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cadena_de(n: u64) -> Vec<(Eslabon, Vec<u8>)> {
        let dir = std::env::temp_dir().join(format!("logeagle-cadena-{n}-{:?}", std::thread::current().id()));
        let mut c = Cadena::abrir(&dir).unwrap();
        let mut out = Vec::new();
        for i in 0..n {
            let contenido = format!("bloque {i}").into_bytes();
            out.push((c.encadenar(&contenido).unwrap(), contenido));
        }
        let _ = std::fs::remove_file(&dir);
        out
    }

    #[test]
    fn una_cadena_intacta_verifica() {
        assert_eq!(verificar(&cadena_de(5)), None);
    }

    #[test]
    fn editar_un_registro_antiguo_se_nota() {
        let mut b = cadena_de(5);
        b[2].1 = b"bloque alterado".to_vec();
        assert_eq!(verificar(&b), Some(Fallo::ContenidoAlterado { seq: 3 }));
    }

    #[test]
    fn borrar_un_bloque_se_nota() {
        let mut b = cadena_de(5);
        b.remove(2);
        assert_eq!(
            verificar(&b),
            Some(Fallo::SecuenciaRota { esperada: 3, encontrada: 4 })
        );
    }

    #[test]
    fn la_cadena_continua_tras_reabrirla() {
        let ruta = std::env::temp_dir().join("logeagle-cadena-reinicio");
        let _ = std::fs::remove_file(&ruta);
        let mut c = Cadena::abrir(&ruta).unwrap();
        c.encadenar(b"antes del reinicio").unwrap();
        let primero = c.ultimo().clone();
        drop(c);

        // Un reinicio no puede hacer que la cadena empiece de cero
        let mut c = Cadena::abrir(&ruta).unwrap();
        let siguiente = c.encadenar(b"despues del reinicio").unwrap();
        assert_eq!(siguiente.seq, 2);
        assert_eq!(siguiente.prev_hash, primero.hash);
        let _ = std::fs::remove_file(&ruta);
    }
}
