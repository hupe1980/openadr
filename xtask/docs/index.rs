use async_trait::async_trait;
use openadr::{client::{Client, VirtualEndNode}, model::*, ven::*};
struct HouseMeter;
#[async_trait]
impl Meter for HouseMeter { async fn read(&self, _: &DueReport) -> Result<Vec<ReportResource>, VenError> { unimplemented!() } }
fn act_on<T: ?Sized>(_: &T) {}
let client: Client<VirtualEndNode> = given();
let config: VenConfig = given();
