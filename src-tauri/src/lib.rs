//! Núcleo do ci-guardiao (biblioteca Rust).
//!
//! Separado do binário Tauri para que os testes de integração usem o
//! scanner e o corretor sem subir a interface gráfica.

pub mod examples;
pub mod fixer;
pub mod known;
pub mod masking;
pub mod rules;
pub mod scanner;
pub mod score;
pub mod timestamp;
pub mod types;
