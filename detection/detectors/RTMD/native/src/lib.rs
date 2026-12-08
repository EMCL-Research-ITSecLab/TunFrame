//! Minimal interfaces for the unchanged upstream RT-MD modules.
pub mod allowlist;
pub mod cache;
pub mod domain;
pub mod algo {
    pub mod salt;
}
pub mod dataset {
    use std::net::IpAddr;
    use snafu::Snafu;

    #[derive(Debug, Snafu)]
    #[snafu(visibility(pub(crate)))]
    pub enum Error { BadDomain }

    pub struct IntermediateDatum {
        pub full: String,
        pub client: IpAddr,
        pub timestamp_ms: u64,
    }
    pub struct Datum<'a> {
        pub timestamp_ms: u64,
        pub suffix: &'a str,
        pub full: &'a str,
        pub domain: &'a str,
        pub subdomain: &'a str,
        pub client: IpAddr,
    }
    pub trait DatumParser {
        fn parse<'a>(&self, datum: &'a IntermediateDatum) -> Result<Datum<'a>, Error>;
    }
}
pub mod method {
    use std::{fmt::{Debug, Display}, net::IpAddr};
    use crate::dataset::Datum;
    pub mod bfcms;

    pub trait AlertSummary: Debug + Display {
        type AlertKind: Debug + Display;
        fn kind(&self) -> Self::AlertKind;
        fn domains(&self) -> impl Iterator<Item = (&str, f64)>;
        fn clients(&self) -> impl Iterator<Item = (IpAddr, u32)>;
    }
    pub trait DetectionMethod {
        type TAlert: AlertSummary;
        fn reset_interval(&self) -> u32;
        fn process_single(&mut self, datum: Datum<'_>) -> color_eyre::Result<(Option<Self::TAlert>, f64)>;
    }
}
