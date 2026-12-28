//! How a check talks to the VTN under test, and what the run leaves alone.
//!
//! One rule holds everything here together: **the run changes no object it did not create.** Every
//! request goes through [`Runner::send`], which remembers what a `POST` created, whoever sent it;
//! [`Runner::cleanup`] deletes exactly that. A VEN object that was there before is never written:
//! granted targets are the union of a VEN's own targets and its resources'
//! `[Def §Targeted Objects]`, so a grant is a new resource.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use super::{Credential, Outcome, RUN_PREFIX, Runner};
use crate::client::{BusinessLogic, Client, ClientError, Query, RawResponse};

/// What a check's steps return: `Ok`, or the outcome that ends it.
pub(super) type Step<T = ()> = Result<T, Outcome>;

/// Whose credential a request carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum As {
    /// Business logic.
    Bl,
    /// The VEN whose view is measured.
    Ven,
    /// A second VEN, which owns what the first must not reach.
    OtherVen,
    /// No credential.
    Nobody,
}

/// How often a request that never reached the VTN is tried.
///
/// A refused connection is not evidence about the specification. An answer, a `500` included, is
/// never asked for twice, and neither is a write that may have arrived.
const ATTEMPTS: u32 = 3;

/// A collection longer than this many pages is not walked to the end.
const MAX_PAGES: usize = 2_000;

/// The VEN object of the client under test.
#[derive(Debug, Clone)]
pub(super) struct OwnVen {
    pub(super) id: String,
    /// The target granted on the VEN object itself. Only a VEN this run created carries one.
    pub(super) target: Option<String>,
}

/// `Ok` if the condition holds, a failure saying what was expected otherwise.
pub(super) fn expect(condition: bool, message: impl Into<String>) -> Step {
    if condition {
        Ok(())
    } else {
        Err(Outcome::Failed(message.into()))
    }
}

pub(super) fn fail<T>(message: impl Into<String>) -> Step<T> {
    Err(Outcome::Failed(message.into()))
}

pub(super) fn skip<T>(message: impl Into<String>) -> Step<T> {
    Err(Outcome::Skipped(message.into()))
}

/// The clause is about an option this VTN does not offer.
pub(super) fn not_applicable<T>(message: impl Into<String>) -> Step<T> {
    Err(Outcome::NotApplicable(message.into()))
}

/// An object's `id`, or an empty string.
pub(super) fn id_of(object: &Value) -> String {
    object["id"].as_str().unwrap_or_default().to_string()
}

pub(super) fn ids(objects: &[Value]) -> Vec<String> {
    objects.iter().map(id_of).collect()
}

fn text(response: &RawResponse) -> String {
    let body = String::from_utf8_lossy(&response.body);
    body.chars().take(600).collect()
}

/// A request that could not be completed. Not reaching the VTN is a skip: it says nothing about
/// what the VTN does.
fn transport(e: ClientError) -> Outcome {
    let mut message = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    if matches!(e, ClientError::Transport(_)) {
        Outcome::Skipped(format!("the VTN could not be reached: {message}"))
    } else {
        Outcome::Failed(format!("the request could not be made: {message}"))
    }
}

impl Runner {
    fn client(&self, who: As) -> &Client<BusinessLogic> {
        match who {
            As::Bl => self.bl.as_ref(),
            As::Ven => self.ven.as_ref(),
            As::OtherVen => self.other_ven.as_ref(),
            As::Nobody => Some(&self.anonymous),
        }
        .expect("the precondition check guarantees this credential")
    }

    /// The `clientID` of the VEN under test.
    pub(super) fn client_id(&self) -> &str {
        self.target
            .ven_client_id
            .as_deref()
            .expect("the precondition check guarantees a clientID")
    }

    /// A name no other object has, carrying this run's tag so that it can be found again.
    pub(super) fn name(&self, kind: &str) -> String {
        let n = self.sequence.fetch_add(1, Ordering::Relaxed);
        format!("{RUN_PREFIX}{}-{kind}-{n}", self.tag)
    }

    /// One exchange, whatever the answer. A `POST` that created something is remembered.
    pub(super) async fn send(
        &self,
        who: As,
        method: &str,
        path: &str,
        query: &Query,
        body: Option<&Value>,
        headers: &[(String, String)],
    ) -> Step<RawResponse> {
        if self.stopped.load(Ordering::Relaxed) {
            return skip("the run was interrupted");
        }
        let creates = method == "POST";
        let mut tries = 0;
        let response = loop {
            tries += 1;
            match self
                .client(who)
                .exchange(method, path, query, body, headers)
                .await
            {
                Ok(response) => break response,
                Err(ClientError::Transport(e))
                    if tries < ATTEMPTS && (method == "GET" || e.is_connect()) =>
                {
                    let wait = std::time::Duration::from_millis(50 << tries);
                    tokio::time::sleep(wait).await;
                }
                Err(e) => {
                    if creates && matches!(&e, ClientError::Transport(e) if !e.is_connect()) {
                        self.lost_answer.store(true, Ordering::Relaxed);
                    }
                    return Err(transport(e));
                }
            }
        };
        if creates && response.status.is_success() {
            match response.json().as_ref().map(id_of) {
                Some(id) if !id.is_empty() => self
                    .litter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(format!("{path}/{id}")),
                // Created, and the answer does not say what: found by name at the end.
                _ => self.lost_answer.store(true, Ordering::Relaxed),
            }
        }
        Ok(response)
    }

    pub(super) async fn get(&self, who: As, path: &str) -> Step<RawResponse> {
        self.send(who, "GET", path, &Query::new(), None, &[]).await
    }

    pub(super) async fn post(&self, who: As, path: &str, body: &Value) -> Step<RawResponse> {
        self.send(who, "POST", path, &Query::new(), Some(body), &[])
            .await
    }

    pub(super) async fn put(&self, who: As, path: &str, body: &Value) -> Step<RawResponse> {
        self.send(who, "PUT", path, &Query::new(), Some(body), &[])
            .await
    }

    pub(super) async fn delete(&self, who: As, path: &str) -> Step<RawResponse> {
        self.send(who, "DELETE", path, &Query::new(), None, &[])
            .await
    }

    /// A `GET` that must succeed, as JSON.
    pub(super) async fn fetch(&self, who: As, path: &str, query: &Query) -> Step<Value> {
        let response = self.send(who, "GET", path, query, None, &[]).await?;
        if !response.status.is_success() {
            return fail(format!(
                "GET /{path} answered {}: {}",
                response.status,
                text(&response)
            ));
        }
        response
            .json()
            .ok_or_else(|| Outcome::Failed(format!("GET /{path} returned no JSON body")))
    }

    /// A `POST` that must answer `201`, as JSON.
    pub(super) async fn create(&self, who: As, collection: &str, body: &Value) -> Step<Value> {
        let response = self.post(who, collection, body).await?;
        if response.status.as_u16() != 201 {
            let role = match who {
                As::Bl => "business logic",
                As::Nobody => "nobody",
                As::Ven | As::OtherVen => "a VEN",
            };
            return fail(format!(
                "POST /{collection} as {role} answered {} (expected 201): {}",
                response.status,
                text(&response)
            ));
        }
        match response.json() {
            Some(object) if object["id"].is_string() => Ok(object),
            _ => fail(format!("POST /{collection} returned no object with an id")),
        }
    }

    /// Every object a query selects, following `next` links to the end `[Def §Pagination]`.
    ///
    /// Never one page: on a VTN that holds other people's objects, what a check looks for — or must
    /// not find — can be on any of them.
    pub(super) async fn walk(&self, who: As, collection: &str, query: &Query) -> Step<Vec<Value>> {
        let (mut out, mut next) = self.page(who, collection, query).await?;
        for _ in 0..MAX_PAGES {
            let Some(link) = next else { return Ok(out) };
            let (page, link) = self.page(who, &link, &Query::new()).await?;
            out.extend(page);
            next = link;
        }
        skip(format!(
            "/{collection} has more than {MAX_PAGES} pages; this check reads all of them"
        ))
    }

    /// One page, by collection or by URL, and the URL its `next` link names.
    pub(super) async fn page(
        &self,
        who: As,
        from: &str,
        query: &Query,
    ) -> Step<(Vec<Value>, Option<String>)> {
        let response = self.send(who, "GET", from, query, None, &[]).await?;
        let items = match response.json() {
            Some(Value::Array(items)) if response.status.is_success() => items,
            _ => {
                return fail(format!(
                    "GET {from} answered {} and no collection: {}",
                    response.status,
                    text(&response)
                ));
            }
        };
        let link = response
            .next_link()
            .map_err(|e| Outcome::Failed(format!("the Link header cannot be read: {e}")))?;
        let Some(target) = link else {
            return Ok((items, None));
        };
        let base = self.anonymous.base_url();
        let link = base
            .join(from)
            .and_then(|here| here.join(&target))
            .map_err(|e| Outcome::Failed(format!("the next link {target:?} is no URL: {e}")))?;
        // The credential goes where the VTN is, not where a link points.
        if link.origin() != base.origin() {
            return fail(format!("the next link points at another origin: {link}"));
        }
        if link.as_str() == from {
            return fail(format!("the next link of {from} names the same page"));
        }
        Ok((items, Some(link.into())))
    }

    pub(super) fn has_other_ven(&self) -> bool {
        self.other_ven.is_some()
    }

    pub(super) fn business_logic_credential(&self) -> Option<&Credential> {
        self.target.business_logic.as_ref()
    }

    pub(super) fn is_under_the_base_url(&self, url: &str) -> bool {
        url.starts_with(self.anonymous.base_url().as_str())
    }

    /// A client-credentials request: the status, the `Cache-Control` header and the body.
    pub(super) async fn request_token(
        &self,
        url: &str,
        id: &str,
        secret: &str,
    ) -> Step<(u16, String, Value)> {
        let unreachable = |e: reqwest::Error| transport(ClientError::Transport(e));
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", id),
            ("client_secret", secret),
        ];
        let response = reqwest::Client::builder()
            .tls_backend_rustls()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(unreachable)?
            .post(url)
            .form(&form)
            .send()
            .await
            .map_err(unreachable)?;
        let status = response.status().as_u16();
        let cache_control = response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = response.bytes().await.map_err(unreachable)?;
        let body = serde_json::from_slice(&body).unwrap_or_default();
        Ok((status, cache_control, body))
    }

    pub(super) async fn make_program(&self) -> Step<String> {
        let body = json!({ "programName": self.name("program") });
        Ok(id_of(&self.create(As::Bl, "programs", &body).await?))
    }

    /// An event only business logic sees: its target is granted to nobody, so a real VEN on the
    /// VTN under test never acts on it.
    pub(super) fn unseen_event(&self, program: &str) -> Value {
        self.event_body(program, &[&format!("{RUN_PREFIX}nobody")])
    }

    /// An event whose one interval is long over.
    pub(super) fn event_body(&self, program: &str, targets: &[&str]) -> Value {
        json!({
            "programID": program,
            "eventName": self.name("event"),
            "targets": targets,
            "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
            "intervals": [
                { "id": 0, "payloads": [{ "type": "IMPORT_CAPACITY_LIMIT", "values": [60] }] }
            ]
        })
    }

    pub(super) async fn make_event(&self, body: &Value) -> Step<String> {
        Ok(id_of(&self.create(As::Bl, "events", body).await?))
    }

    /// A programme and an event any VEN may report on.
    pub(super) async fn reportable_event(&self) -> Step<String> {
        let program = self.make_program().await?;
        self.make_event(&self.event_body(&program, &[])).await
    }

    /// A report with one resource and one interval.
    pub(super) fn report_body(&self, event: &str) -> Value {
        json!({
            "eventID": event,
            "clientName": self.name("client"),
            "reportName": self.name("report"),
            "payloadDescriptors": [
                { "payloadType": "USAGE", "readingType": "DIRECT_READ", "units": "KWH" }
            ],
            "resources": [{
                "resourceName": self.name("resource"),
                "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
                "intervals": [{ "id": 0, "payloads": [{ "type": "USAGE", "values": [12.5] }] }]
            }]
        })
    }

    /// The VEN object the client under test already has, if any.
    pub(super) async fn existing_ven(&self) -> Step<Option<OwnVen>> {
        if let Some(known) = self
            .own_ven
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Ok(Some(known));
        }
        let found = self
            .walk(As::Ven, "vens", &Query::new())
            .await?
            .into_iter()
            .find(|v| v["clientID"].as_str() == Some(self.client_id()))
            .map(|v| OwnVen {
                id: id_of(&v),
                target: None,
            });
        self.remember_ven(found.clone());
        Ok(found)
    }

    fn remember_ven(&self, ven: Option<OwnVen>) {
        *self.own_ven.lock().unwrap_or_else(|e| e.into_inner()) = ven;
    }

    /// The VEN object of the client under test, created if it has none.
    pub(super) async fn own_ven(&self) -> Step<OwnVen> {
        if let Some(ven) = self.existing_ven().await? {
            return Ok(ven);
        }
        let target = self.name("ven-target");
        let body = json!({
            "clientID": self.client_id(),
            "venName": self.name("ven"),
            "targets": [target],
        });
        let ven = OwnVen {
            id: id_of(&self.create(As::Bl, "vens", &body).await?),
            target: Some(target),
        };
        self.remember_ven(Some(ven.clone()));
        Ok(ven)
    }

    /// Grant the VEN under test a target nobody else holds, through a new resource.
    pub(super) async fn grant(&self, kind: &str) -> Step<String> {
        let ven = self.own_ven().await?;
        let target = self.name(kind);
        let body = json!({
            "clientID": self.client_id(),
            "venID": ven.id,
            "resourceName": self.name("grant"),
            "targets": [target],
        });
        self.create(As::Bl, "resources", &body).await?;
        Ok(target)
    }

    /// A VEN object of another client.
    pub(super) async fn foreign_ven(&self) -> Step<String> {
        let body = json!({
            "clientID": self.name("another-client"),
            "venName": self.name("other-ven"),
        });
        Ok(id_of(&self.create(As::Bl, "vens", &body).await?))
    }

    /// A resource of another client's VEN.
    pub(super) async fn foreign_resource(&self) -> Step<String> {
        let client = self.name("another-client");
        let ven = json!({ "clientID": client, "venName": self.name("other-ven") });
        let ven = id_of(&self.create(As::Bl, "vens", &ven).await?);
        let body = json!({
            "clientID": client,
            "venID": ven,
            "resourceName": self.name("other-resource"),
        });
        Ok(id_of(&self.create(As::Bl, "resources", &body).await?))
    }

    pub(super) async fn offers_websocket(&self) -> Step<bool> {
        let notifiers = self.fetch(As::Bl, "notifiers", &Query::new()).await?;
        Ok(notifiers["WEBSOCKET"].as_bool() == Some(true))
    }

    /// A subscription body that needs no callback, on one programme or on all.
    pub(super) fn socket_subscription(&self, program: Option<&str>) -> Value {
        let mut body = json!({
            "clientName": self.name("subscriber"),
            "objectOperations": [
                { "objects": ["EVENT"], "operations": ["CREATE"], "mechanism": "WEBSOCKET" }
            ],
        });
        if let Some(program) = program {
            body["programID"] = json!(program);
        }
        body
    }

    /// A subscription owned by business logic.
    ///
    /// Over WebSocket, because a webhook subscription exists only after its callback answered the
    /// echo challenge `[Def §Security > Webhooks]`, and this suite runs no public HTTPS server.
    pub(super) async fn foreign_subscription(&self) -> Step<String> {
        if !self.offers_websocket().await? {
            return skip(
                "this VTN offers no WEBSOCKET, and a webhook subscription would need a public \
                 https callback that answers the echo challenge",
            );
        }
        let body = self.socket_subscription(None);
        Ok(id_of(&self.create(As::Bl, "subscriptions", &body).await?))
    }

    /// Delete everything the run created, newest first, and say what could not be deleted.
    ///
    /// An object that went with its parent answers `404`, which is success.
    pub async fn cleanup(&self) -> Vec<String> {
        self.stopped.store(false, Ordering::Relaxed);
        // Without business logic the VEN made whatever there is, and may delete some of it. Without
        // either it was a VTN that asks for no credential.
        let who = match (&self.bl, &self.ven) {
            (Some(_), _) => As::Bl,
            (None, Some(_)) => As::Ven,
            (None, None) => As::Nobody,
        };
        if self.lost_answer.swap(false, Ordering::Relaxed) {
            self.find_by_name(who).await;
        }
        let litter = std::mem::take(&mut *self.litter.lock().unwrap_or_else(|e| e.into_inner()));
        let mut left = Vec::new();
        for path in litter.into_iter().rev() {
            let gone = match self.delete(who, &path).await {
                Ok(response) => response.status.is_success() || response.status.as_u16() == 404,
                Err(_) => false,
            };
            if !gone {
                left.push(path);
            }
        }
        left
    }

    /// Add objects carrying this run's tag to the litter: a write whose answer was lost may have
    /// created one nobody told us about.
    async fn find_by_name(&self, who: As) {
        for (collection, field) in [
            ("programs", "programName"),
            ("events", "eventName"),
            ("vens", "venName"),
            ("resources", "resourceName"),
            ("subscriptions", "clientName"),
            ("reports", "reportName"),
        ] {
            let Ok(objects) = self.walk(who, collection, &Query::new()).await else {
                continue;
            };
            let mut litter = self.litter.lock().unwrap_or_else(|e| e.into_inner());
            for object in objects {
                let ours = object[field]
                    .as_str()
                    .is_some_and(|n| n.contains(&self.tag));
                let path = format!("{collection}/{}", id_of(&object));
                if ours && !litter.contains(&path) {
                    litter.push(path);
                }
            }
        }
    }
}
