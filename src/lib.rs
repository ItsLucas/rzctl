//! Protocol and transport library for the SO6120 embedded controller.
//!
//! This crate intentionally exposes only the two write commands confirmed in
//! the RZ09-0581x EC 01.04 firmware. Flash, reset, power, arbitrary mailbox
//! writes, and arbitrary USB writes are out of scope.

pub mod controller;
mod hardware_lock;
pub mod host;
pub mod mailbox;
pub mod model;
pub mod report;
pub mod usb;
