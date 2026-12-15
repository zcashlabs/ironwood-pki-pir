//! ZIP-XXXX §5–§6 native P8 PIR table preparation, Query Host HTTP service, and O(1) wallet
//! registry client (`ironwood-pki-pir`).

pub mod client;
pub mod error;
pub mod framing;
pub mod server;
pub mod table;

#[cfg(test)]
mod tests;

pub use client::{
    ClientStats, HttpTransport, LOOKUP_ATTEMPTS_MAX, MapHttpResponse, PkiPirClient,
    RegistryClient, RegistryTransport, RouterTransport,
};
pub use error::PirError;
pub use framing::{
    P8_RAW_QUERY_PAYLOAD_BYTES, P8_RAW_REPLY_PAYLOAD_BYTES, QUERY_HEADER_BYTES, QUERY_MAGIC_BYTES,
    QUERY_NONCE_BYTES, QueryHeader, encode_query_request, encode_query_response,
    parse_query_request, parse_query_response,
};
pub use server::{
    ApiErrorBody, CACHE_CONTROL_IMMUTABLE, CACHE_CONTROL_NO_STORE, HEADER_MAP_SHA256, QueryHost,
    QueryHostConfig, RawPublicationInput, RawTableInput,
};
pub use table::{
    MockClientSecret, MockPirBackend, MockTableData, NativeP8Backend, NativeP8TableData,
    PirBackend, PreparedPirTable, QueryScratchGuard, QueryScratchPool,
};
