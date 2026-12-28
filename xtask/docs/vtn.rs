use openadr::{mqtt::*, vtn::{*, notify::*, store::*}};
let auth: openadr::vtn::auth::StaticTokenAuth = given();
let vtn: Vtn = given();
let my_app: axum::Router = given();
let storage: std::sync::Arc<MemoryStorage> = given();
let broker_url = "mqtts://broker.example.com:8883";
