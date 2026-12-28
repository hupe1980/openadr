//! A black-box conformance suite for **any** OpenADR 3 (1.1.0) VTN.
//!
//! It speaks nothing but HTTP. Given a base URL and credentials it runs against any VTN, whoever
//! wrote it and in whatever language. The `conformance` feature alone is enough to build it.
//!
//! ## What a result means
//!
//! * **Passed**: the VTN did what the cited clause says.
//! * **Failed**: it did something else. The message says what was expected and what arrived.
//! * **Skipped**: the check could not be run, for want of a credential for example. A skip is not a
//!   pass, and the report never adds the two together.
//! * **Not applicable**: the clause is about an option this VTN does not offer, such as MQTT.
//!
//! Every check cites the sentence it tests in [`Check::clause`]: a failure has to be arguable. A
//! check without a sentence in an OpenADR document is a [`Severity::Extension`].
//!
//! ## It writes, and changes nothing it did not create
//!
//! Half the interesting behaviour is what a VTN does with a `POST`, so the suite creates objects
//! under names prefixed with [`RUN_PREFIX`] and deletes them afterwards, whether or not a check
//! failed. It never sends a `PUT` or `DELETE` to an object that was there before, and events that
//! no VEN needs to see are aimed at a target nobody holds; the others are long over. [`Runner::stop`] ends a run early with
//! the same cleanup; what could not be deleted is named in [`Report::left_behind`].

use std::fmt;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU32, Ordering},
};

use crate::client::{BusinessLogic, Client, ClientError};

mod checks;
mod report;
mod run;

pub use checks::checks;
pub use report::RunMeta;

/// Prefix for every object the suite creates, so a run is identifiable and cleanable.
pub const RUN_PREFIX: &str = "oadr-conformance-";

/// How much a failure means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// The specification says **SHALL** or **MUST**. A failure is non-conformance.
    Required,
    /// The specification says **SHOULD**, or leaves the choice open while naming a preference.
    Recommended,
    /// Not in the specification at all: something this implementation adds, checked so that a
    /// report can say whether a peer happens to support it. A failure is *information*.
    Extension,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Required => "required",
            Severity::Recommended => "recommended",
            Severity::Extension => "extension",
        })
    }
}

/// What a check needs before it can run at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// Business-logic credentials only.
    BusinessLogic,
    /// Business logic *and* a VEN, because the check is about the boundary between them.
    BothRoles,
    /// Business logic and two VENs of different clients: only a VEN can create a report, so only a
    /// second one can own a report the first must not see.
    TwoVens,
    /// Nothing: the endpoint is unauthenticated.
    Nothing,
}

/// One thing the suite checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Check {
    /// Stable identifier, for a report a human diffs between runs.
    pub id: &'static str,
    /// The sentence being tested, in this repository's citation convention.
    pub clause: &'static str,
    /// What the check asserts, in one line.
    pub title: &'static str,
    /// What a failure means.
    pub severity: Severity,
    /// What the check needs in order to run.
    pub needs: Needs,
}

/// What happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The VTN did what the clause requires.
    Passed,
    /// It did something else.
    Failed(String),
    /// The check could not be attempted, and this is why.
    Skipped(String),
    /// The clause is about something optional that this VTN does not offer.
    NotApplicable(String),
}

impl Outcome {
    /// Whether this is a pass.
    pub fn is_passed(&self) -> bool {
        matches!(self, Outcome::Passed)
    }
    /// Whether this is a failure.
    pub fn is_failed(&self) -> bool {
        matches!(self, Outcome::Failed(_))
    }
    /// Whether this was not attempted.
    pub fn is_skipped(&self) -> bool {
        matches!(self, Outcome::Skipped(_))
    }
    /// Whether the clause does not apply to this VTN.
    pub fn is_not_applicable(&self) -> bool {
        matches!(self, Outcome::NotApplicable(_))
    }
    /// The word for it in JSON.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Passed => "passed",
            Outcome::Failed(_) => "failed",
            Outcome::Skipped(_) => "skipped",
            Outcome::NotApplicable(_) => "notApplicable",
        }
    }
    /// Why it is not a pass.
    fn reason(&self) -> Option<&str> {
        match self {
            Outcome::Passed => None,
            Outcome::Failed(m) | Outcome::Skipped(m) | Outcome::NotApplicable(m) => Some(m),
        }
    }
}

/// One check and what it found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The check.
    pub check: Check,
    /// What happened.
    pub outcome: Outcome,
}

/// Everything one run found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The VTN this ran against.
    pub target: String,
    /// One entry per check, in the order they ran.
    pub findings: Vec<Finding>,
    /// Objects the run created and could not delete, as `collection/id`.
    pub left_behind: Vec<String>,
}

impl Report {
    /// How many passed, failed and were skipped, at a given severity.
    pub fn tally(&self, severity: Severity) -> (usize, usize, usize) {
        let mut counts = (0, 0, 0);
        for finding in self
            .findings
            .iter()
            .filter(|f| f.check.severity == severity)
        {
            match finding.outcome {
                Outcome::Passed => counts.0 += 1,
                Outcome::Failed(_) => counts.1 += 1,
                Outcome::Skipped(_) => counts.2 += 1,
                Outcome::NotApplicable(_) => {}
            }
        }
        counts
    }

    /// The checks that failed.
    pub fn failures(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.outcome.is_failed())
    }

    /// The report as JSON, for a published interoperability matrix.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "target": self.target,
            "conformant": self.is_conformant(),
            "leftBehind": self.left_behind,
            "findings": self.findings.iter().map(|f| serde_json::json!({
                "id": f.check.id,
                "clause": f.check.clause,
                "title": f.check.title,
                "severity": f.check.severity.to_string(),
                "outcome": f.outcome.name(),
                "detail": f.outcome.reason(),
            })).collect::<Vec<_>>(),
        })
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "openadr conformance — {}", self.target)?;
        writeln!(f)?;
        for finding in &self.findings {
            let mark = match finding.outcome {
                Outcome::Passed => "pass",
                Outcome::Failed(_) => "FAIL",
                Outcome::Skipped(_) => "skip",
                Outcome::NotApplicable(_) => "n/a ",
            };
            writeln!(
                f,
                "{mark}  {:<46}  {}  {}",
                finding.check.id, finding.check.clause, finding.check.title
            )?;
            if let Some(reason) = finding.outcome.reason() {
                writeln!(f, "      {reason}")?;
            }
        }
        writeln!(f)?;
        for severity in [
            Severity::Required,
            Severity::Recommended,
            Severity::Extension,
        ] {
            let (passed, failed, skipped) = self.tally(severity);
            if passed + failed + skipped == 0 {
                continue;
            }
            writeln!(
                f,
                "{severity:<12} {passed} passed, {failed} failed, {skipped} skipped"
            )?;
        }
        writeln!(f)?;
        for path in &self.left_behind {
            writeln!(f, "left behind: {path} could not be deleted")?;
        }
        writeln!(f, "{}", self.headline())
    }
}

/// How to reach the VTN under test.
#[derive(Debug, Clone)]
pub struct Target {
    /// Base URL, including the base path.
    pub base_url: String,
    /// A business-logic bearer token, or credentials to obtain one.
    pub business_logic: Option<Credential>,
    /// A VEN bearer token, or credentials to obtain one.
    ///
    /// Without it every object-privacy check skips — and object privacy is the half of OpenADR 3
    /// most worth measuring, so a run without VEN credentials is a much weaker run.
    pub ven: Option<Credential>,
    /// The `clientID` the VEN credential authenticates as.
    ///
    /// The suite cannot discover it: a VTN maps a token to a `clientID` "by means not specified
    /// here" `[Def §VEN Created Object Privacy]`. Without it the checks that need business logic to
    /// grant this VEN a target skip.
    pub ven_client_id: Option<String>,
    /// A credential of a second VEN, with another `clientID`.
    ///
    /// Optional: without it the checks on who may see and change a report skip, because business
    /// logic cannot create one.
    pub other_ven: Option<Credential>,
}

/// A credential, in whichever of the two shapes a deployment has.
#[derive(Clone)]
pub enum Credential {
    /// A pre-shared bearer token.
    Token(String),
    /// OAuth2 client credentials, exchanged at the token endpoint the VTN advertises.
    ClientCredentials {
        /// The client identifier.
        id: String,
        /// The client secret.
        secret: String,
    },
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credential::Token(_) => f.write_str("Token(<redacted>)"),
            Credential::ClientCredentials { id, .. } => f
                .debug_struct("ClientCredentials")
                .field("id", id)
                .field("secret", &"<redacted>")
                .finish(),
        }
    }
}

impl Target {
    /// A target with no credentials — enough for the unauthenticated checks and nothing else.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            business_logic: None,
            ven: None,
            ven_client_id: None,
            other_ven: None,
        }
    }

    /// Set the business-logic credential.
    pub fn with_business_logic(mut self, credential: Credential) -> Self {
        self.business_logic = Some(credential);
        self
    }

    /// Set the VEN credential and the `clientID` it authenticates as.
    pub fn with_ven(mut self, credential: Credential, client_id: impl Into<String>) -> Self {
        self.ven = Some(credential);
        self.ven_client_id = Some(client_id.into());
        self
    }

    /// Set the credential of a second VEN.
    pub fn with_other_ven(mut self, credential: Credential) -> Self {
        self.other_ven = Some(credential);
        self
    }
}

/// Runs the suite against one VTN.
pub struct Runner {
    target: Target,
    // One client type for every credential: a check has to send what a role may not.
    bl: Option<Client<BusinessLogic>>,
    ven: Option<Client<BusinessLogic>>,
    other_ven: Option<Client<BusinessLogic>>,
    anonymous: Client<BusinessLogic>,
    /// Names everything this run creates.
    tag: String,
    sequence: AtomicU32,
    /// `collection/id` of everything created, oldest first.
    litter: Mutex<Vec<String>>,
    /// A write may have created something whose id never arrived.
    lost_answer: AtomicBool,
    stopped: AtomicBool,
    own_ven: Mutex<Option<run::OwnVen>>,
}

impl fmt::Debug for Runner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runner")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl Runner {
    /// Build a runner. Fails only if the base URL cannot be parsed.
    pub fn new(target: Target) -> Result<Self, ClientError> {
        let client = |credential: &Option<Credential>| {
            credential
                .as_ref()
                .map(|c| build(&target.base_url, c))
                .transpose()
        };
        let since_1970 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Ok(Self {
            bl: client(&target.business_logic)?,
            ven: client(&target.ven)?,
            other_ven: client(&target.other_ven)?,
            anonymous: Client::builder(&target.base_url)?.build()?,
            tag: format!("{:x}-{:x}", since_1970.as_micros(), std::process::id()),
            sequence: AtomicU32::new(0),
            litter: Mutex::default(),
            lost_answer: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            own_ven: Mutex::default(),
            target,
        })
    }

    /// Run everything, then delete what the run created.
    ///
    /// Keep polling the future until it is done, also after [`Runner::stop`]: dropping it drops
    /// the cleanup.
    pub async fn run(&self) -> Report {
        let mut report = Report {
            target: self.target.base_url.clone(),
            ..Report::default()
        };
        for check in checks() {
            let outcome = match self.precondition(check) {
                Some(reason) => Outcome::Skipped(reason),
                None => checks::run_one(self, check).await,
            };
            report.findings.push(Finding {
                check: *check,
                outcome,
            });
        }
        report.left_behind = self.cleanup().await;
        report
    }

    /// End the run after the request in flight. The remaining checks are skipped and
    /// [`Runner::run`] still deletes what it created.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }

    /// `collection/id` of everything created and not yet deleted.
    pub fn created(&self) -> Vec<String> {
        self.litter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Why a check cannot run, if it cannot.
    fn precondition(&self, check: &Check) -> Option<String> {
        let bl = self
            .bl
            .is_none()
            .then_some("no business-logic credential was supplied");
        let ven = || match (&self.ven, &self.target.ven_client_id) {
            (None, _) => Some("no VEN credential was supplied"),
            (_, None) => Some("the VEN's clientID was not supplied"),
            _ => None,
        };
        let other = || {
            self.other_ven
                .is_none()
                .then_some("no credential for a second VEN was supplied")
        };
        match check.needs {
            Needs::Nothing => None,
            Needs::BusinessLogic => bl,
            Needs::BothRoles => bl.or_else(ven),
            Needs::TwoVens => bl.or_else(ven).or_else(other),
        }
        .map(str::to_string)
    }
}

fn build(base_url: &str, credential: &Credential) -> Result<Client<BusinessLogic>, ClientError> {
    let builder = Client::builder(base_url)?;
    match credential {
        Credential::Token(token) => builder.bearer_token(token),
        Credential::ClientCredentials { id, secret } => {
            builder.credentials(crate::client::Credentials::new(id, secret))
        }
    }
    .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &'static str, severity: Severity, outcome: Outcome) -> Finding {
        Finding {
            check: Check {
                id,
                clause: "[API]",
                title: "t",
                severity,
                needs: Needs::Nothing,
            },
            outcome,
        }
    }

    #[test]
    fn a_skip_is_not_a_pass() {
        // The whole reason there are three outcomes. A suite that counts what it could not attempt
        // as success produces a number nobody can act on.
        let report = Report {
            target: "https://vtn.test".into(),
            findings: vec![
                finding("a", Severity::Required, Outcome::Passed),
                finding(
                    "b",
                    Severity::Required,
                    Outcome::Skipped("no broker".into()),
                ),
            ],
            left_behind: Vec::new(),
        };
        assert_eq!(report.tally(Severity::Required), (1, 0, 1));
        assert!(
            report.is_conformant(),
            "a skip is not a failure either — it is an absence of evidence"
        );
        assert!(
            report
                .to_string()
                .contains("No required check failed. 1 of 2 was not attempted.")
        );
    }

    #[test]
    fn an_extension_failure_does_not_overturn_a_required_pass() {
        let mut report = Report {
            target: "https://vtn.test".into(),
            findings: vec![
                finding("baseline", Severity::Required, Outcome::Passed),
                finding(
                    "ext",
                    Severity::Extension,
                    Outcome::Failed("no ETag".into()),
                ),
            ],
            left_behind: Vec::new(),
        };
        assert!(
            report.is_conformant(),
            "an extension this VTN happens not to implement is information, not non-conformance"
        );

        report.findings.push(finding(
            "req",
            Severity::Required,
            Outcome::Failed("no".into()),
        ));
        assert!(!report.is_conformant());
        assert_eq!(report.failures().count(), 2);
        assert!(report.to_string().contains("NOT CONFORMANT"));
    }

    #[test]
    fn every_check_is_uniquely_identified_and_cites_a_clause() {
        // The identifier is what a human diffs between two runs, and the clause is what makes a
        // failure arguable. A check that cannot name a sentence is asserting an opinion.
        let mut ids: Vec<&str> = checks().iter().map(|c| c.id).collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count, "two checks share an identifier");

        for check in checks() {
            assert!(!check.clause.is_empty(), "{} cites nothing", check.id);
            assert!(
                check.severity != Severity::Extension || check.clause.contains("extension"),
                "{} is marked Extension but cites {}",
                check.id,
                check.clause
            );
        }
    }

    #[test]
    fn the_report_renders_as_json_for_a_matrix() {
        let report = Report {
            target: "https://vtn.test".into(),
            findings: vec![finding(
                "a",
                Severity::Required,
                Outcome::Failed("expected 201".into()),
            )],
            left_behind: vec!["programs/prg-1".into()],
        };
        let json = report.to_json();
        assert_eq!(json["conformant"], false);
        assert_eq!(json["leftBehind"][0], "programs/prg-1");
        assert_eq!(json["findings"][0]["outcome"], "failed");
        assert_eq!(json["findings"][0]["detail"], "expected 201");
    }

    #[test]
    fn a_credential_never_prints_its_secret() {
        let rendered = format!(
            "{:?}",
            Credential::ClientCredentials {
                id: "bl-1".into(),
                secret: "hunter2".into(),
            }
        );
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(rendered.contains("bl-1"));
        assert!(!format!("{:?}", Credential::Token("t0ken".into())).contains("t0ken"));
    }
}
