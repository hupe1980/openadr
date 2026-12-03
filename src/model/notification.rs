//! The notification body a VTN pushes to subscribers.
//!
//! The same JSON shape is delivered by every transport: an HTTP webhook `POST`, an MQTT publish, or
//! a WebSocket frame. Only the envelope differs.

use crate::std_shim::Vec;
use serde::{Deserialize, Serialize};

use super::{
    ids::{ObjectId, Target},
    objects::{
        Event, ObjectType, Operation, Program, Report, Resource, Subscription, Targeting, Ven,
    },
};

/// The object a notification is about, discriminated by `objectType`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "objectType", content = "object")]
pub enum AnyObject {
    /// A programme.
    #[serde(rename = "PROGRAM")]
    Program(Program),
    /// An event.
    #[serde(rename = "EVENT")]
    Event(Event),
    /// A report.
    #[serde(rename = "REPORT")]
    Report(Report),
    /// A subscription.
    #[serde(rename = "SUBSCRIPTION")]
    Subscription(Subscription),
    /// A VEN.
    #[serde(rename = "VEN")]
    Ven(Ven),
    /// A resource.
    #[serde(rename = "RESOURCE")]
    Resource(Resource),
}

impl AnyObject {
    /// The identifier of the wrapped object.
    pub fn id(&self) -> &ObjectId {
        match self {
            AnyObject::Program(o) => &o.id,
            AnyObject::Event(o) => &o.id,
            AnyObject::Report(o) => &o.id,
            AnyObject::Subscription(o) => &o.id,
            AnyObject::Ven(o) => &o.id,
            AnyObject::Resource(o) => &o.id,
        }
    }

    /// The type of the wrapped object.
    pub fn object_type(&self) -> ObjectType {
        match self {
            AnyObject::Program(_) => ObjectType::Program,
            AnyObject::Event(_) => ObjectType::Event,
            AnyObject::Report(_) => ObjectType::Report,
            AnyObject::Subscription(_) => ObjectType::Subscription,
            AnyObject::Ven(_) => ObjectType::Ven,
            AnyObject::Resource(_) => ObjectType::Resource,
        }
    }

    /// Who may read the wrapped object: a programme's or event's targeting, and nothing for the
    /// owned types (`ven`, `resource`, `subscription`, `report`), whose privacy is ownership
    /// `[Def §Object Privacy]`.
    pub fn targeting(&self) -> Targeting<'_> {
        match self {
            AnyObject::Program(o) => o.content.targeting(),
            AnyObject::Event(o) => o.content.targeting(),
            _ => Targeting::NONE,
        }
    }

    /// The same object with its targeting replaced, for the types target hiding applies to.
    ///
    /// `program` and `event` carry the targets a recipient may see `[Def §Targeted Objects]`;
    /// every other type is returned unchanged, because target hiding "is not performed on ven,
    /// resource, or subscription objects" `[Def §Object Privacy]` and a report has none.
    #[must_use]
    pub fn with_targeting(self, targets: Vec<Target>, nested: Vec<Vec<Target>>) -> Self {
        match self {
            AnyObject::Program(mut o) => {
                o.content.targets = targets;
                o.content.nested_targets = nested;
                AnyObject::Program(o)
            }
            AnyObject::Event(mut o) => {
                o.content.targets = targets;
                o.content.nested_targets = nested;
                AnyObject::Event(o)
            }
            other => other,
        }
    }

    /// The programme this object belongs to, where that is meaningful.
    pub fn program_id(&self) -> Option<&ObjectId> {
        match self {
            AnyObject::Program(o) => Some(&o.id),
            AnyObject::Event(o) => Some(&o.content.program_id),
            AnyObject::Subscription(o) => o.content.program_id.as_ref(),
            _ => None,
        }
    }
}

/// A change of state, as delivered to a subscriber.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    /// What happened.
    pub operation: Operation,
    /// The object it happened to, plus its `objectType` discriminator.
    #[serde(flatten)]
    pub object: AnyObject,
}

impl Notification {
    /// Build a notification.
    ///
    /// No envelope `targets`: 1.1.0 removed the field, and the object carries the targets its
    /// recipient may see `[CL API-08]`. A peer that still sends one is read (the schema allows
    /// additional properties) and ignored.
    pub fn new(operation: Operation, object: AnyObject) -> Self {
        Self { operation, object }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProgramName, ProgramRequest};

    fn program() -> Program {
        Program {
            id: "0".parse().unwrap(),
            created_date_time: "2023-06-15T15:51:29Z".parse().unwrap(),
            modification_date_time: "2023-06-15T15:51:29Z".parse().unwrap(),
            object_type: ObjectType::Program,
            content: ProgramRequest::new(ProgramName::new("myProgram").unwrap()),
        }
    }

    #[test]
    fn notification_matches_the_specification_example_shape() {
        let n = Notification::new(Operation::Update, AnyObject::Program(program()));
        let v: serde_json::Value = serde_json::to_value(&n).unwrap();
        assert_eq!(v["objectType"], "PROGRAM");
        assert_eq!(v["operation"], "UPDATE");
        assert_eq!(v["object"]["programName"], "myProgram");
        // The nested object keeps its own discriminator, as in the specification's example.
        assert_eq!(v["object"]["objectType"], "PROGRAM");
    }

    #[test]
    fn notification_round_trips() {
        let n = Notification::new(Operation::Create, AnyObject::Program(program()));
        let back: Notification = serde_json::from_str(&serde_json::to_string(&n).unwrap()).unwrap();
        assert_eq!(n, back);
    }
}
