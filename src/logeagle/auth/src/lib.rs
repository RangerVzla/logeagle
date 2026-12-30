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

//! Autenticación contra el directorio corporativo.
//!
//! El núcleo abierto ya trae el andamiaje: `UserType::External` distingue a
//! quien viene de un directorio, y `sso_binding` resuelve cómo vincular una
//! identidad externa con una cuenta existente. Lo que falta —y es lo que hay
//! aquí— es el conector que pregunta al directorio si la contraseña es correcta.

pub mod evento;
pub mod ldap;
pub mod reserva;
pub mod roles;

pub use ldap::{ConfigLdap, FalloLdap, Identidad, ModoEnlace};
pub use evento::{registrar_rechazo, registrar_uso_de_reserva};
pub use roles::{ErrorMapa, MapaRoles, RolInterno};
pub use reserva::{ConfigReserva, Decision, decidir};
