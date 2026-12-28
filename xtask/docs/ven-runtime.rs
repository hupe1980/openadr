use std::time::Duration;
use async_trait::async_trait;
use openadr::{client::{Client, VirtualEndNode}, model::*, ven::*};
struct HouseMeter;
#[async_trait]
impl Meter for HouseMeter { async fn read(&self, _: &DueReport) -> Result<Vec<ReportResource>, VenError> { unimplemented!() } }
fn act_on<T: ?Sized>(_: &T) {}
fn idle() {}
fn read_register(_: i32) -> Value { unimplemented!() }
let token: String = given();
let ven: VenRuntime<HouseMeter> = given();
let config: VenConfig = given();
