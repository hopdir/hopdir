//! Which devices belong to an account, decided by the devices and not by the
//! server (ADR 0107).
//!
//! The account has a list of its devices in which every change is signed by a
//! device already on it ([`chain`]). The server keeps the list and passes it
//! on; each device checks it and lets in, or connects to, only the keys on it.
//! A new device gets on the list from an old one, after the user has compared
//! a short code on both, or with the recovery code ([`code`]).
//!
//! [`Keeper`] is one device's side of all this. It talks to nobody: it is told
//! what the server says and what the user does, and answers with what to send.
//! The daemon and the phone and TV apps use the same one.

pub mod chain;
pub mod code;
mod keeper;

pub use chain::{BadChain, Chain, Member};
pub use keeper::{Allows, Keeper, Kept, Out, Start};
