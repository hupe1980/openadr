use std::sync::Arc;
use openadr::{core::*, model::*, vtn::{*, auth::*, notify::*, store::*}};
fn rtc_seconds() -> i64 { 0 }
fn my_own_routes() -> axum::Router { unimplemented!() }
let body: Vec<u8> = given();
let events: Vec<(&ObjectId, &EventRequest)> = given();
let (now, from, to): (Timestamp, Timestamp, Timestamp) = given();
let url: String = given();
let auth: StaticTokenAuth = given();
let storage: MemoryStorage = given();
let request: ProgramRequest = given();
