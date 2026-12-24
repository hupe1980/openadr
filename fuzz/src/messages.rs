//! Every object schema of the OpenAPI document and the type that reads it.
//!
//! **Generated file — do not edit.** Regenerate with `cargo xtask codegen`.

use openadr::model as m;

use super::{Check, check};

/// Schema name, and [`check`] for its type.
pub const MESSAGES: &[(&str, Check)] = &[
    ("authError", check::<m::OAuthError>),
    ("authServerInfo", check::<m::AuthServerInfo>),
    (
        "clientCredentialRequest",
        check::<m::ClientCredentialRequest>,
    ),
    (
        "clientCredentialResponse",
        check::<m::ClientCredentialResponse>,
    ),
    ("curveUnits", check::<m::CurveUnits>),
    ("event", check::<m::Event>),
    ("eventPayloadDescriptor", check::<m::EventPayloadDescriptor>),
    ("eventRequest", check::<m::EventRequest>),
    ("interval", check::<m::Interval>),
    ("intervalPeriod", check::<m::IntervalPeriod>),
    (
        "mqttNotifierAuthenticationAnonymous",
        check::<m::MqttAuthentication>,
    ),
    (
        "mqttNotifierAuthenticationCertificate",
        check::<m::MqttAuthentication>,
    ),
    (
        "mqttNotifierAuthenticationOauth2BearerToken",
        check::<m::MqttAuthentication>,
    ),
    ("mqttNotifierBindingObject", check::<m::MqttNotifierBinding>),
    ("mqttUploadRequest", check::<m::MqttUploadRequest>),
    ("notification", check::<m::Notification>),
    ("notifierOperationsTopics", check::<m::NotifierTopics>),
    ("notifierTopicsResponse", check::<m::TopicsResponse>),
    ("notifiersResponse", check::<m::NotifiersResponse>),
    ("objectMetadata", check::<m::ObjectMetadata>),
    ("objectOperation", check::<m::ObjectOperation>),
    ("point", check::<m::Point>),
    ("problem", check::<m::Problem>),
    ("program", check::<m::Program>),
    ("programDescription", check::<m::ProgramDescription>),
    ("programRequest", check::<m::ProgramRequest>),
    ("report", check::<m::Report>),
    ("reportDescriptor", check::<m::ReportDescriptor>),
    (
        "reportPayloadDescriptor",
        check::<m::ReportPayloadDescriptor>,
    ),
    ("reportRequest", check::<m::ReportRequest>),
    ("reportResource", check::<m::ReportResource>),
    ("resource", check::<m::Resource>),
    ("resourceRequest", check::<m::ResourceRequest>),
    ("subscription", check::<m::Subscription>),
    ("subscriptionRequest", check::<m::SubscriptionRequest>),
    ("valuesMap", check::<m::ValuesMap>),
    ("ven", check::<m::Ven>),
    ("venRequest", check::<m::VenRequest>),
];
