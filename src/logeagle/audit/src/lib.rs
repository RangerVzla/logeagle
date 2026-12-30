// Copyright 2026 logeagle
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Auditoría del propio sistema: quién entró, qué consultó, qué cambió.
//!
//! El núcleo abierto ya trae el contrato (`audit::AuditPublisher`), la semántica
//! (`config::meta::audit`) y los puntos de llamada. Lo que falta —y es lo que
//! vive aquí— es la tubería: el tipo del mensaje, la cola que no bloquea la
//! petición que se está auditando, y la cadena de integridad.

pub mod auditor;
pub mod anchor;
pub mod chain;
pub mod publicador;
#[cfg(feature = "http")]
pub mod http;
pub mod sign;

pub use publicador::{Publicador, dia_de_hoy};
pub use anchor::{Ancla, Anclas, Constancia};
pub use sign::{ConfigPkcs11, Firma, Firmante, FirmanteFichero, firmante_por_configuracion};
pub use auditor::{
    AUDIT_STREAM, AuditMessage, AuditTarget, Protocol, ResponseMeta, enqueue, redacted_state,
};
