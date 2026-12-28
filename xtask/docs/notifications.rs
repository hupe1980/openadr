use std::{sync::Arc, time::Duration};
use async_trait::async_trait;
use axum::http::{HeaderMap, StatusCode};
use openadr::vtn::{*, notify::*, store::*};
fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str { headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default() }
let key: String = given();
let storage: Arc<MemoryStorage> = given();
