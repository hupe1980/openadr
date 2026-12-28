//! The checks: one line each here, one function each in the module it names.
//!
//! A check is a sentence of the specification turned into requests and an assertion. They run in
//! this order. Discovery is first, because a VTN that fails it fails the rest for the same reason;
//! the checks that need a VEN with no `ven` object come before anything creates one.

use super::run::Step;
use super::{Check, Needs, Outcome, Runner, Severity};

mod collections;
mod discovery;
mod http;
mod lifecycle;
mod ownership;
mod push;
mod reports;
mod targets;
mod values;

/// List and dispatch from one table, so a check cannot be in one and not in the other.
macro_rules! suite {
    ($($severity:ident $needs:ident $id:literal $clause:literal $title:literal => $function:path;)*) => {
        /// Every check, in the order they run.
        pub fn checks() -> &'static [Check] {
            &[$(Check {
                id: $id,
                clause: $clause,
                title: $title,
                severity: Severity::$severity,
                needs: Needs::$needs,
            }),*]
        }

        pub(super) async fn run_one(run: &Runner, check: &Check) -> Outcome {
            // Boxed: every check is a state machine of its own, and together they are large.
            let step: Step = match check.id {
                $($id => Box::pin($function(run)).await,)*
                other => unreachable!("{other} is not in the table"),
            };
            match step {
                Ok(()) => Outcome::Passed,
                Err(outcome) => outcome,
            }
        }
    };
}

suite! {
    // -- discovery ---------------------------------------------------------
    Required Nothing "auth-server-unauthenticated" "[API /auth/server]"
        "GET /auth/server answers without credentials and names a token URL"
        => discovery::auth_server;
    Required BusinessLogic "webhooks-are-supported" "[Def §Notifications] [API notifiersResponse]"
        "GET /notifiers says WEBHOOK: true, which every VTN must support"
        => discovery::webhooks_are_supported;
    Required BusinessLogic "callbacks-are-verified" "[Def §Security > Webhooks]"
        "a webhook subscription is refused when its callback is not https or does not answer the echo challenge"
        => discovery::callbacks_are_verified;
    Required Nothing "unauthenticated-write-refused" "[API securitySchemes]"
        "a write with no credentials is refused"
        => discovery::unauthenticated_write;

    // -- object lifecycle --------------------------------------------------
    Required BusinessLogic "create-stamps-metadata" "[API objectMetadata]"
        "POST answers 201 and the VTN stamps id, timestamps and objectType"
        => lifecycle::create_stamps_metadata;
    Required BusinessLogic "create-ignores-client-metadata" "[Def §POST and PUT]"
        "id and createdDateTime in a request body are ignored, not honoured"
        => lifecycle::create_ignores_client_metadata;
    Required BusinessLogic "update-moves-modification-time" "[API objectMetadata]"
        "PUT advances modificationDateTime and leaves createdDateTime alone"
        => lifecycle::update_moves_modification_time;
    Required BusinessLogic "missing-object-is-404-problem" "[Def §Response Codes and Errors]"
        "a missing object answers 404 with a problem body"
        => lifecycle::missing_object;
    Required BusinessLogic "malformed-body-is-400-problem" "[Def §Response Codes and Errors]"
        "a malformed request body answers 400 with a problem body"
        => lifecycle::malformed_body;
    Required BusinessLogic "program-name-is-unique" "[Def §Object Names]"
        "a second programme with the same programName is refused"
        => lifecycle::program_name_is_unique;
    Required BusinessLogic "ven-name-is-unique" "[Def §Object Names]"
        "a second ven with the same venName is refused"
        => lifecycle::ven_name_is_unique;
    Required BusinessLogic "resource-name-is-unique-in-its-ven" "[Def §Object Names]"
        "a second resource with the same resourceName is refused under one ven and accepted under another"
        => lifecycle::resource_name_is_unique;
    Required BusinessLogic "event-needs-a-programme" "[API eventRequest]"
        "an event naming a programme that does not exist is refused"
        => lifecycle::event_needs_a_programme;
    Required BusinessLogic "programme-delete-takes-its-children" "[Def §Object Deletion] [CL DEF-03]"
        "deleting a programme deletes its events and the subscriptions scoped to it"
        => lifecycle::programme_delete;
    Required BothRoles "event-delete-takes-its-reports" "[Def §Object Deletion] [CL DEF-03]"
        "deleting an event deletes its reports, and so does deleting its programme"
        => lifecycle::event_delete;
    Required BusinessLogic "ven-delete-takes-its-resources" "[Def §Object Deletion] [CL DEF-03]"
        "deleting a ven deletes its resources"
        => lifecycle::ven_delete;

    // -- collections -------------------------------------------------------
    Required BusinessLogic "large-limit-is-capped-not-refused" "[Def §Pagination] [CL API-16]"
        "a limit above the VTN's page size is served, capped, rather than refused"
        => collections::large_limit;
    Required BusinessLogic "page-size-is-at-least-50" "[Def §Pagination] [CL API-16]"
        "of 51 objects, limit=50 and no limit at all both return 50"
        => collections::page_size;
    Required BusinessLogic "next-link-walks-the-collection" "[Def §Pagination] [CL API-15]"
        "Link: rel=\"next\" walks a collection exactly once and is absent on the last page"
        => collections::next_link;
    Required BusinessLogic "paging-survives-changes" "[Def §Pagination]"
        "an object updated or created while a client pages repeats and loses no other object"
        => collections::paging_survives_changes;
    Required BusinessLogic "pagination-is-complete-and-ordered" "[Def §Pagination]"
        "skip and limit walk a collection once, with no gap or repeat"
        => collections::skip_and_limit;
    Required BusinessLogic "filters-are-additive" "[Def §Response Filtering]"
        "two filters narrow together rather than either one winning"
        => collections::filters_are_additive;
    Extension BusinessLogic "targets-accept-both-forms" "[extension] both forms occur in the field"
        "?targets=a&targets=b and ?targets=a,b mean the same thing"
        => collections::targets_accept_both_forms;
    Required BusinessLogic "active-excludes-transpired-events" "[API /events ?active]"
        "?active=true drops events whose intervals have all elapsed"
        => collections::active;
    Required BusinessLogic "program-name-lookup" "[CL API-19; API GET /programs]"
        "GET /programs?programName= finds one programme without paging"
        => collections::program_name_lookup;

    // -- values ------------------------------------------------------------
    Required BusinessLogic "forever-duration-round-trips" "[UG §7.3]"
        "a P9999Y duration survives a write and a read unchanged"
        => values::forever;
    Required BusinessLogic "now-sentinel-round-trips" "[UG §7.3]"
        "a 0001-01-01 start survives a write and a read as a start, not as a date"
        => values::now;
    Required BusinessLogic "interval-payloads-round-trip" "[API eventRequest]"
        "an event's intervals and payloads come back equal to what was written"
        => values::intervals;
    Required BusinessLogic "prices-are-not-rounded" "[API values]"
        "a price comes back as the number that was sent, however it is written"
        => values::prices;
    Required BusinessLogic "datetime-form-is-enforced" "[Def §Datetime] [Def §Duration]"
        "timestamps are written with T, Z and whole seconds; other timestamp forms and non-ISO 8601 durations get 400"
        => values::datetime_form;
    Required BusinessLogic "payload-labels-resolve" "[CL API-17]"
        "a payload typed by its descriptor's payloadLabel is accepted and comes back with the label"
        => values::payload_labels;
    Required BusinessLogic "report-conditions-need-a-reading-type" "[CL API-13]"
        "a reportDescriptor with conditions and no readingType is refused"
        => values::report_conditions;
    Recommended BusinessLogic "target-lists-are-bounded" "[API eventRequest.targets]"
        "an event with 129 targets, one above the schema's maxItems, is refused"
        => values::target_lists_are_bounded;

    // -- enrolment ---------------------------------------------------------
    Required BothRoles "resource-needs-a-ven" "[Def §VEN Created Object Privacy] [CL DEF-05]"
        "a resource from a VEN client that has no ven object answers 400"
        => ownership::resource_needs_a_ven;
    Required BothRoles "ven-cannot-grant-itself-targets" "[CL API-02; Def §BL Created Object Privacy]"
        "a VEN-written ven body naming targets is refused with 403"
        => ownership::ven_grants_itself_targets;
    Required BothRoles "ven-cannot-name-its-identity" "[Def §VEN Created Object Privacy] [CL API-02]"
        "a VEN naming clientID on a ven or resource, or venID on a resource, is refused with 403"
        => ownership::ven_names_its_identity;
    Required BothRoles "ven-cannot-claim-a-client" "[Def §VEN Created Object Privacy] [CL API-02]"
        "a VEN naming clientID on a report or a subscription is refused with 403"
        => ownership::ven_claims_a_client;
    Required BothRoles "client-has-one-ven" "[Def §VEN Created Object Privacy] [CL DEF-05]"
        "a second ven object from the same VEN client answers 409"
        => ownership::client_has_one_ven;
    Required BothRoles "ven-cannot-grant-a-resource-targets" "[CL API-02; API resourceRequest]"
        "a VEN-written resource body naming targets is refused with 403"
        => ownership::ven_grants_a_resource_targets;
    Required BothRoles "ven-update-keeps-targets" "[Def §Targeted Objects] [CL API-02]"
        "a VEN's own PUT leaves the targets business logic granted in place"
        => ownership::ven_update_keeps_targets;

    // -- targeting ---------------------------------------------------------
    Required BothRoles "ven-cannot-write-programmes" "[API securitySchemes]"
        "a VEN cannot create a programme"
        => targets::ven_writes_programmes;
    Required BothRoles "untargeted-objects-are-visible" "[Def §Object Privacy]"
        "an untargeted programme is readable by a VEN"
        => targets::untargeted_visible;
    Required BothRoles "ungranted-targets-are-invisible" "[Def §Object Privacy]"
        "a VEN cannot read an event targeted at a group it was not granted"
        => targets::ungranted_invisible;
    Required BothRoles "granted-targets-are-visible" "[Def §Targeted Objects]"
        "a VEN reads an event targeted at a group its ven or one of its resources was granted, without naming it"
        => targets::granted_visible;
    Required BothRoles "target-hiding-on-reads" "[Def §Targeted Objects]"
        "a granted VEN sees only its own targets on the object, never the full set"
        => targets::target_hiding;
    Recommended BothRoles "target-filter-cannot-probe" "[Def §Targeted Objects] (erratum filed)"
        "a VEN's ?targets= matches only targets it can see, so it cannot probe"
        => targets::filter_cannot_probe;
    Required BothRoles "nested-targets-match-whole-lists" "[Def §Targeted Objects]"
        "a nestedTargets list matches only when every string of it is granted"
        => targets::nested_targets;
    Required BothRoles "hidden-object-is-404-not-403" "[Def §Targeted Objects]"
        "a programme or event hidden by targeting answers 404 by id"
        => targets::hidden_is_404;

    // -- ownership ---------------------------------------------------------
    Required BothRoles "ven-reads-only-its-own-vens" "[Def §VEN Created Object Privacy]"
        "GET /vens returns only the VEN objects whose clientID is the caller's"
        => ownership::reads_own_vens;
    Required BothRoles "ven-reads-only-its-own-resources" "[Def §VEN Created Object Privacy]"
        "a VEN reads only the resources belonging to it"
        => ownership::reads_own_resources;
    Required BothRoles "ven-reads-only-its-own-subscriptions" "[Def §VEN Created Object Privacy]"
        "GET /subscriptions returns only the caller's, tokens included"
        => ownership::reads_own_subscriptions;
    Required TwoVens "ven-reads-only-its-own-reports" "[Def §VEN Created Object Privacy]"
        "a VEN reads only the reports it filed"
        => ownership::reads_own_reports;
    Required BothRoles "ven-cannot-change-a-foreign-ven" "[Def §VEN Created Object Privacy]"
        "a VEN can neither replace nor delete another client's VEN object"
        => ownership::changes_foreign_ven;
    Required BothRoles "ven-cannot-change-a-foreign-resource" "[Def §VEN Created Object Privacy]"
        "a VEN can neither replace nor delete a resource under another client's VEN"
        => ownership::changes_foreign_resource;
    Required BothRoles "ven-cannot-change-a-foreign-subscription" "[Def §VEN Created Object Privacy]"
        "a VEN can neither replace nor delete another client's subscription"
        => ownership::changes_foreign_subscription;
    Required TwoVens "ven-cannot-change-a-foreign-report" "[Def §VEN Created Object Privacy]"
        "a VEN can neither replace nor delete another VEN's report"
        => ownership::changes_foreign_report;
    Required BothRoles "foreign-objects-refuse-every-verb" "[Def §VEN Created Object Privacy]"
        "GET, PUT and DELETE by id agree: none of them reaches another client's object"
        => ownership::every_verb_is_refused;
    Recommended BothRoles "foreign-objects-look-missing" "[Def §Object Privacy]"
        "a VEN gets the same status for another client's object as for one that does not exist"
        => ownership::foreign_looks_missing;

    // -- reports -----------------------------------------------------------
    Required BothRoles "report-round-trips" "[API reportRequest]"
        "a report a VEN files comes back with its resources, intervals and values intact"
        => reports::round_trip;
    Required BothRoles "report-is-stamped" "[Def §VEN Created Object Privacy]"
        "the VTN writes the filing VEN's clientID into a report"
        => reports::is_stamped;
    Required BothRoles "report-filters-by-event" "[API /reports ?eventID]"
        "GET /reports?eventID= returns that event's reports and no others"
        => reports::filters_by_event;
    Required BothRoles "report-needs-an-event" "[API reportRequest.eventID]"
        "a report naming an event that does not exist is refused"
        => reports::needs_an_event;

    // -- optional transports -----------------------------------------------
    Required BusinessLogic "mqtt-binding-shape" "[Def §Notifications > MQTT]"
        "the MQTT binding names URIS, a serialization and an authentication method"
        => push::mqtt_binding_shape;
    Required BothRoles "mqtt-collection-topics-are-business-logic-only" "[Def §Targeted Objects]"
        "a VEN cannot obtain a collection-wide topic name"
        => push::collection_topics;
    Required BothRoles "mqtt-ven-scoped-topics" "[Def §Notifications > MQTT]"
        "a VEN obtains its own topics, and they carry UPDATE and DELETE"
        => push::ven_topics;
    Required BothRoles "mqtt-foreign-ven-topics-refused" "[Def §Targeted Objects]"
        "a VEN cannot obtain another VEN's topic names"
        => push::foreign_topics;
    Required BothRoles "upload-topics-are-ven-only" "[Def §MQTT Upstream] [CL API-12]"
        "with upstreamSupported, a VEN is told its upload topic and business logic is not"
        => push::upload_topics;
    Required BothRoles "websocket-mechanism-follows-notifiers" "[CL API-11]"
        "a WEBSOCKET subscription is accepted exactly when GET /notifiers offers it, and never with a callbackUrl"
        => push::websocket_mechanism;

    // -- the HTTP contract -------------------------------------------------
    Required Nothing "invalid-token-is-named" "[Def §Invalid Tokens] [CL API-09]"
        "a rejected bearer token gets 401 with error=\"invalid_token\" (RFC 6750 §3)"
        => http::invalid_token;
    Required Nothing "unauthorized-names-the-scheme" "RFC 9110 §11.6.1"
        "a 401 carries WWW-Authenticate, so a client knows what to present"
        => http::unauthorized;
    Required BusinessLogic "token-response-is-not-stored" "RFC 6749 §5.1"
        "a response carrying an access token says Cache-Control: no-store"
        => http::token_response;
    Recommended BusinessLogic "foreign-media-type-is-refused" "[API createProgram requestBody] RFC 9110 §15.5.16"
        "a body labelled with a media type the endpoint does not declare answers 415"
        => http::foreign_media_type;
    Extension BusinessLogic "etag-and-conditional-read" "[extension] RFC 9110 §8.8"
        "GET carries an ETag and a matching If-None-Match answers 304"
        => http::etag;
    Extension BusinessLogic "problem-uses-the-rfc-9457-media-type" "[extension] RFC 9457 §3"
        "an error body is served as application/problem+json"
        => http::problem_media_type;
    Extension BusinessLogic "problem-carries-a-traceable-instance" "[extension] RFC 9457 §3.1.5"
        "an error's problem.instance matches the response's request id header"
        => http::problem_instance;
    Extension BusinessLogic "reads-declare-a-caching-policy" "[extension] RFC 9111 §5.2.2"
        "a read says how it may be cached, because its body depends on who asked"
        => http::caching_policy;
}
