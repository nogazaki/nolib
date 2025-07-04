//! Cryptography algorithms
//!
//! # Security Warning
//! Theses implementations are for learning purposes and should not be used in anything serious.

#![no_std]
#![allow(incomplete_features)]
#![allow(missing_copy_implementations)]
#![feature(specialization)]
#![feature(min_generic_const_args)]
#![feature(inherent_associated_types)]

pub mod utils;

pub mod cipher;
pub mod hash;
pub mod mac;
