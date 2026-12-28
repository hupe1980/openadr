use std::time::Duration;
use openadr::{client::*, core::*, model::*};
use serde_json::Value;
use tokio::time::sleep;
const MAX_SLEEP: Duration = Duration::from_secs(60);
fn apply<T: ?Sized>(_: &T) {}
fn release() {}
fn rebuild_timeline(_: &[Event]) {}
let url = "https://vtn.example.com/openadr3/1.1.0";
let (secret, token): (String, String) = given();
let bl: Client<BusinessLogic> = given();
let ven: Client<VirtualEndNode> = given();
let client: Client<BusinessLogic> = given();
let (id, event_id, program_id, ven_id): (ObjectId, ObjectId, ObjectId, ObjectId) = given();
let (gold, silver): (Target, Target) = given();
let (query, program, interval): (Query, Program, Duration) = given();
let (program_name, ven_name): (ProgramName, VenName) = given();
let (resource_name, client_name): (ResourceName, ClientName) = given();
let body: Value = given();
let etag: Option<&str> = None;
