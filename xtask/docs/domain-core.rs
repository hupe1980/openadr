use openadr::{core::*, model::*, schema};
fn apply<T: ?Sized>(_: &T) {}
fn submit<A, B, T: ?Sized>(_: A, _: B, _: &T) {}
let (now, from, to): (Timestamp, Timestamp, Timestamp) = given();
let start: StartTime = given();
let expander = IntervalExpander::at(now);
let (program, program_id, resource, descriptor): (Program, ObjectId, ReportResource, ReportDescriptor) = given();
let event: Event = given();
let events: Vec<Event> = given();
let sequence = expander.sequence(&event.content)?;
let window: ExpandedInterval = given();
let cap: PayloadType = given();
let payload: ValuesMap = given();
