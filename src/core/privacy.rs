//! Object privacy.
//!
//! OpenADR 3's privacy model has two halves (Definitions §Object Privacy):
//!
//! * **Ownership.** A VEN reads only the `ven`, `resource`, `subscription` and `report` objects
//!   whose `clientID` matches its own. Business logic reads everything.
//! * **Targeting.** Business logic *grants* targets to a VEN by writing them on that VEN's `ven` and
//!   `resource` objects; the grant is their union. A `program` or `event` that carries `targets` or
//!   `nestedTargets` is readable by a VEN granted any one of its `targets`, or every string of one
//!   of its `nestedTargets` lists — without asking. A `targets` query only filters. The response
//!   shows only what the grant covers `[Def §Targeted Objects]` `[CL API-14]`.
//!
//! Both directions — what a VEN reading a targeted object may see, and whether to notify one — go
//! through this module, and the notification path uses the same trimming (D-150).
//!
//! Both halves live in [`Access`]: one type, constructed once per request, consulted by the storage
//! query *before* pagination and by the handler afterwards for target hiding. Anything that decides
//! who may see what goes through it, because a rule implemented in three places is a rule with three
//! chances to leak a competitor's dispatch schedule.
//!
//! The two questions it answers are not independent: [`Access::visible`] is *defined in terms of*
//! [`Access::target_filter`], which is the shape a SQL backend renders. There is one predicate, so
//! the database's answer and the handler's cannot drift.
//!
//! Guide: <https://hupe1980.github.io/openadr/docs/object-privacy/>.

use crate::std_shim::{BTreeMap, Vec};

use crate::model::{ClientId, Target, Targeting};

/// What a client is allowed to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// Business logic: unrestricted read access.
    BusinessLogic,
    /// A VEN, identified by its client id and holding a set of granted targets.
    Ven {
        /// The identity the VTN stamps on objects this client creates.
        client_id: ClientId,
        /// Targets granted through the client's `ven` and `resource` objects.
        grant: Grant,
    },
    /// An unauthenticated reader of a public tariff server.
    ///
    /// Treated as a VEN with an empty grant: untargeted objects are readable, targeted ones are not.
    Anonymous,
}

impl Role {
    /// The client identity, if this role has one.
    pub fn client_id(&self) -> Option<&ClientId> {
        match self {
            Role::Ven { client_id, .. } => Some(client_id),
            _ => None,
        }
    }

    /// Whether this role reads without restriction.
    pub fn is_business_logic(&self) -> bool {
        matches!(self, Role::BusinessLogic)
    }

    /// The granted targets, empty for business logic and anonymous callers.
    pub fn grant(&self) -> &Grant {
        match self {
            Role::Ven { grant, .. } => grant,
            _ => Grant::EMPTY_REF,
        }
    }
}

/// The targets a client has been granted.
///
/// The union of the `targets` on the client's `ven` object and on every `resource` belonging to it
/// `[Def §Targeted Objects]`: "granted targets = ven.targets ∪ resource_1.targets ∪ …".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grant {
    targets: Vec<Target>,
}

impl Grant {
    const EMPTY_REF: &'static Grant = &Grant {
        targets: Vec::new(),
    };

    /// An empty grant.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build from an iterator, sorting and de-duplicating.
    pub fn from_targets(targets: impl IntoIterator<Item = Target>) -> Self {
        let mut grant = Self::default();
        grant.extend(targets);
        grant
    }

    /// The granted targets, sorted.
    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    /// Whether anything has been granted.
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// Whether a specific target is granted.
    pub fn contains(&self, target: &Target) -> bool {
        self.targets.binary_search(target).is_ok()
    }

    /// Add targets, keeping the set sorted and unique.
    pub fn extend(&mut self, targets: impl IntoIterator<Item = Target>) {
        self.targets.extend(targets);
        self.targets.sort();
        self.targets.dedup();
    }
}

/// Who is asking, and what they asked for.
///
/// Built once per request and passed *into* the storage query, so that filtering happens before
/// pagination. Filtering a page after it has been cut produces short pages and silently lost
/// records: a VEN entitled to one of two requested targets would see a handful of its events and a
/// client that stops on a short page would miss the rest.
#[derive(Debug, Clone)]
pub struct Access {
    role: Role,
    requested: Vec<Target>,
}

/// What a reader may see of a targeted object: the result of target hiding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visible {
    /// The object's `targets` the reader was granted.
    pub targets: Vec<Target>,
    /// The object's `nestedTargets` lists the reader was granted *whole*.
    pub nested: Vec<Vec<Target>>,
}

impl Access {
    /// Access for a collection read, with the `?targets=` filter the caller named, if any.
    ///
    /// Naming no targets no longer hides targeted objects: 1.1.0 returns every granted match
    /// unasked, and the parameter "only filters the result" `[CL API-14]`.
    pub fn list(role: Role, requested: Vec<Target>) -> Self {
        Self { role, requested }
    }

    /// Access for a read by id, where the id is the request.
    ///
    /// The grant still applies, so guessing ids reveals nothing (`404`), and target hiding still
    /// applies to the response.
    pub fn by_id(role: Role) -> Self {
        Self::list(role, Vec::new())
    }

    /// Access for push delivery to a subscriber: a subscription's `targets` filter as a query's do
    /// `[Def §Targeted Objects]`.
    pub fn push(role: Role, subscription_targets: Vec<Target>) -> Self {
        Self::list(role, subscription_targets)
    }

    /// Unrestricted access, for internal queries that must see everything.
    pub fn unrestricted() -> Self {
        Self::by_id(Role::BusinessLogic)
    }

    /// The caller's role.
    pub fn role(&self) -> &Role {
        &self.role
    }

    /// The targets the caller asked for.
    pub fn requested(&self) -> &[Target] {
        &self.requested
    }

    /// Whether the caller is business logic.
    pub fn is_business_logic(&self) -> bool {
        self.role.is_business_logic()
    }

    /// The caller's client id, if it has one.
    pub fn client_id(&self) -> Option<&ClientId> {
        self.role.client_id()
    }

    /// Whether a targeted object is visible at all, and passes the caller's filter.
    pub fn admits(&self, targeting: Targeting<'_>) -> bool {
        self.target_filter().admits(targeting)
    }

    /// The target predicate, as data a storage backend can render into a query.
    ///
    /// A SQL backend must filter before it paginates, which means the rule has to reach the
    /// `WHERE` clause. Handing the backend *data* rather than asking it to re-derive the rule is
    /// what keeps object privacy to one implementation.
    pub fn target_filter(&self) -> TargetFilter {
        match (self.role.is_business_logic(), self.requested.is_empty()) {
            (true, true) => TargetFilter::Any,
            (true, false) => TargetFilter::Carries(self.requested.clone()),
            (false, true) => TargetFilter::Granted(self.role.grant().targets().to_vec()),
            // A VEN's query matches only on what it may *see*, never on the stored set: otherwise
            // `?targets=["B"]` from a VEN granted `["A"]` returns an event targeted `["A","B"]` and
            // tells it `B` exists, which target hiding is there to prevent. The Definition's Step 3
            // reads the other way; this is filed as an erratum (B-23).
            (false, false) => TargetFilter::GrantedCarries {
                granted: self.role.grant().targets().to_vec(),
                wanted: self.requested.clone(),
            },
        }
    }

    /// The plain `?targets=` filter, with no privacy in it.
    ///
    /// `ven` and `resource` objects are gated by *ownership*: `[Def §Object Privacy]` says target
    /// hiding is deliberately not performed on them, "as these objects are read-able only by a
    /// specific VEN". So `?targets=` on those collections is an ordinary additive filter, and
    /// running the privacy rule there as well would hide a VEN's own object from it whenever
    /// business logic had granted it a target.
    pub fn requested_filter(&self) -> TargetFilter {
        if self.requested.is_empty() {
            TargetFilter::Any
        } else {
            TargetFilter::Carries(self.requested.clone())
        }
    }

    /// Whether an owned object is visible, as data a backend can render into a query.
    pub fn owner_filter(&self) -> OwnerFilter {
        match &self.role {
            Role::BusinessLogic => OwnerFilter::Any,
            Role::Ven { client_id, .. } => OwnerFilter::Only(client_id.clone()),
            Role::Anonymous => OwnerFilter::Nothing,
        }
    }

    /// What the caller may see of a targeted object, or `None` if it may not see it.
    ///
    /// Target hiding `[Def §Targeted Objects, Step 4]`: `targets` keeps only granted strings, and
    /// `nestedTargets` only the lists whose every string is granted — never a partly granted list,
    /// which would name a target the reader does not hold. Business logic sees everything.
    pub fn visible(&self, targeting: Targeting<'_>) -> Option<Visible> {
        // Visibility *is* the filter. Deriving it here rather than restating the rule is what stops
        // the predicate a backend renders into SQL and the one evaluated in memory from drifting.
        if !self.target_filter().admits(targeting) {
            return None;
        }
        if self.role.is_business_logic() {
            return Some(Visible {
                targets: targeting.targets.to_vec(),
                nested: targeting.nested.to_vec(),
            });
        }
        let grant = self.role.grant();
        let mut targets: Vec<Target> = targeting
            .targets
            .iter()
            .filter(|t| grant.contains(t))
            .cloned()
            .collect();
        targets.sort();
        targets.dedup();
        let nested = targeting
            .nested
            .iter()
            .filter(|list| list.iter().all(|t| grant.contains(t)))
            .cloned()
            .collect();
        Some(Visible { targets, nested })
    }

    /// Whether a client-owned object (`ven`, `resource`, `subscription`, `report`) belongs to the
    /// caller.
    pub fn owns(&self, owner: Option<&ClientId>) -> bool {
        self.owner_filter().admits(owner)
    }
}

/// The targeting predicate, reduced to something a query can express.
///
/// Four shapes, and a backend renders each; [`TargetFilter::admits`] is the meaning they must agree
/// with, and the storage suite holds every backend to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetFilter {
    /// Everything: business logic, unfiltered.
    Any,
    /// What a VEN granted these may read: untargeted objects, objects one of whose `targets` is
    /// granted, and objects one of whose `nestedTargets` lists is granted whole.
    Granted(Vec<Target>),
    /// Objects carrying one of these strings, in `targets` or in any `nestedTargets` list:
    /// business logic's `?targets=`, and the plain filter on owned collections. An untargeted
    /// object carries none, so it does not match.
    Carries(Vec<Target>),
    /// A VEN's `?targets=`: objects whose *visible* targets carry one of `wanted` — a granted
    /// `targets` string in `wanted`, or a wholly granted nested list holding one. Visibility is
    /// implied, so this needs no separate [`TargetFilter::Granted`] clause.
    GrantedCarries {
        /// The VEN's grant.
        granted: Vec<Target>,
        /// The query's targets.
        wanted: Vec<Target>,
    },
}

impl TargetFilter {
    /// Evaluate in memory. A backend that renders this into SQL must agree with this function.
    pub fn admits(&self, object: Targeting<'_>) -> bool {
        let within = |granted: &[Target], list: &[Target]| list.iter().all(|t| granted.contains(t));
        match self {
            TargetFilter::Any => true,
            TargetFilter::Granted(granted) => {
                object.is_untargeted()
                    || object.targets.iter().any(|t| granted.contains(t))
                    || object.nested.iter().any(|list| within(granted, list))
            }
            TargetFilter::Carries(wanted) => object.strings().any(|t| wanted.contains(t)),
            TargetFilter::GrantedCarries { granted, wanted } => {
                object
                    .targets
                    .iter()
                    .any(|t| granted.contains(t) && wanted.contains(t))
                    || object.nested.iter().any(|list| {
                        within(granted, list) && list.iter().any(|t| wanted.contains(t))
                    })
            }
        }
    }
}

/// The ownership predicate, reduced to something a query can express.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerFilter {
    /// Every object, whoever owns it.
    Any,
    /// Only objects owned by this client.
    Only(ClientId),
    /// Nothing: an unauthenticated caller owns no objects.
    Nothing,
}

impl OwnerFilter {
    /// Evaluate in memory.
    pub fn admits(&self, owner: Option<&ClientId>) -> bool {
        match self {
            OwnerFilter::Any => true,
            OwnerFilter::Only(mine) => owner == Some(mine),
            OwnerFilter::Nothing => false,
        }
    }
}

/// Builds grants for many clients at once, from their `ven` and `resource` targets.
#[derive(Debug, Default)]
pub struct GrantIndex {
    by_client: BTreeMap<ClientId, Grant>,
}

impl GrantIndex {
    /// An empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record targets for a client, from either its VEN object or one of its resources.
    pub fn add(&mut self, client_id: &ClientId, targets: impl IntoIterator<Item = Target>) {
        match self.by_client.get_mut(client_id) {
            Some(grant) => grant.extend(targets),
            None => {
                self.by_client
                    .insert(client_id.clone(), Grant::from_targets(targets));
            }
        }
    }

    /// The grant for a client, or an empty one.
    pub fn get(&self, client_id: &ClientId) -> Grant {
        self.by_client.get(client_id).cloned().unwrap_or_default()
    }

    /// Every grant.
    pub fn iter(&self) -> impl Iterator<Item = (&ClientId, &Grant)> {
        self.by_client.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::std_shim::vec;

    fn t(s: &str) -> Target {
        Target::new(s).unwrap()
    }

    fn ts(list: &[&str]) -> Vec<Target> {
        list.iter().map(|s| t(s)).collect()
    }

    fn ven(grants: &[&str]) -> Role {
        Role::Ven {
            client_id: ClientId::new("ven-client").unwrap(),
            grant: Grant::from_targets(grants.iter().map(|s| t(s))),
        }
    }

    fn plain(targets: &[Target]) -> Targeting<'_> {
        Targeting {
            targets,
            nested: &[],
        }
    }

    #[test]
    fn business_logic_sees_every_target() {
        let a = Access::list(Role::BusinessLogic, vec![]);
        let object = ts(&["gold", "silver"]);
        assert_eq!(a.visible(plain(&object)).unwrap().targets, object);
    }

    #[test]
    fn a_ven_sees_its_granted_objects_without_asking() {
        // 1.1.0 overturned D-045's gate: no `?targets=` needed `[CL API-14]`.
        let gold = ts(&["gold"]);
        assert!(Access::list(ven(&["gold"]), vec![]).admits(plain(&gold)));
        assert!(!Access::list(ven(&["silver"]), vec![]).admits(plain(&gold)));
        assert!(!Access::list(Role::Anonymous, vec![]).admits(plain(&gold)));
    }

    #[test]
    fn untargeted_objects_are_public_to_every_reader() {
        assert!(Access::list(ven(&[]), vec![]).admits(Targeting::NONE));
        assert!(Access::list(Role::Anonymous, vec![]).admits(Targeting::NONE));
    }

    #[test]
    fn a_query_only_filters_and_drops_untargeted_objects() {
        // `[Def §Targeted Objects, Step 3]`: remove what does not carry a queried string.
        let a = Access::list(Role::BusinessLogic, vec![t("gold")]);
        assert!(a.admits(plain(&ts(&["gold"]))));
        assert!(!a.admits(plain(&ts(&["silver"]))));
        assert!(!a.admits(Targeting::NONE));
        assert!(!Access::list(ven(&["gold"]), vec![t("gold")]).admits(Targeting::NONE));
    }

    #[test]
    fn a_ven_query_cannot_probe_for_targets_it_was_not_granted() {
        // SR-002: granted A, event [A,B], `?targets=["B"]` — returned, it would tell the VEN that
        // `B` exists. Matched on what it may see, it is not returned.
        let ab = ts(&["A", "B"]);
        let a = Access::list(ven(&["A"]), vec![t("B")]);
        assert!(!a.admits(plain(&ab)));
        assert!(Access::list(ven(&["A"]), vec![t("A")]).admits(plain(&ab)));
    }

    #[test]
    fn the_definitions_nested_targets_example() {
        // `[Def §Targeted Objects]`, verbatim.
        let nested = vec![ts(&["region1", "EVSE"]), ts(&["region2", "EVSE"])];
        let event = Targeting {
            targets: &[],
            nested: &nested,
        };
        let ven01 = Access::list(ven(&["region1", "EVSE", "PV"]), vec![]);
        let ven02 = Access::list(ven(&["region2", "EVSE"]), vec![]);
        let ven03 = Access::list(ven(&["region3", "EVSE"]), vec![]);
        assert_eq!(
            ven01.visible(event).unwrap().nested,
            vec![ts(&["region1", "EVSE"])],
            "VEN 01 sees only the list it holds whole"
        );
        assert_eq!(
            ven02.visible(event).unwrap().nested,
            vec![ts(&["region2", "EVSE"])]
        );
        assert!(ven03.visible(event).is_none(), "EVSE alone matches no list");
    }

    #[test]
    fn target_hiding_never_leaks_the_objects_other_groups() {
        let a = Access::list(ven(&["gold"]), vec![]);
        let object = ts(&["gold", "silver", "bronze"]);
        let nested = vec![ts(&["gold", "silver"])];
        let seen = a
            .visible(Targeting {
                targets: &object,
                nested: &nested,
            })
            .unwrap();
        assert_eq!(seen.targets, ts(&["gold"]));
        assert!(
            seen.nested.is_empty(),
            "a partly granted list names a target the VEN lacks"
        );
    }

    #[test]
    fn push_filters_on_the_subscription_targets() {
        let gold = ts(&["gold"]);
        assert!(Access::push(ven(&["gold"]), vec![]).admits(plain(&gold)));
        assert!(!Access::push(ven(&["gold"]), vec![t("silver")]).admits(plain(&gold)));
        assert!(!Access::push(ven(&["gold"]), vec![]).admits(plain(&ts(&["silver"]))));
    }

    #[test]
    fn the_requested_filter_carries_no_privacy() {
        let a = Access::list(ven(&[]), vec![t("gold")]);
        assert!(a.requested_filter().admits(plain(&ts(&["gold"]))));
        assert!(!a.requested_filter().admits(plain(&ts(&["silver"]))));
        assert!(!a.requested_filter().admits(Targeting::NONE));
        assert_eq!(
            Access::list(ven(&[]), vec![]).requested_filter(),
            TargetFilter::Any
        );
    }

    #[test]
    fn ownership_is_by_client_id() {
        let a = Access::list(ven(&[]), vec![]);
        let mine = ClientId::new("ven-client").unwrap();
        let theirs = ClientId::new("other").unwrap();
        assert!(a.owns(Some(&mine)));
        assert!(!a.owns(Some(&theirs)));
        assert!(!a.owns(None));
        assert!(Access::list(Role::BusinessLogic, vec![]).owns(Some(&theirs)));
        assert!(!Access::list(Role::Anonymous, vec![]).owns(Some(&mine)));
    }

    #[test]
    fn the_filter_agrees_with_visibility_over_a_cross_product() {
        // The filter is what a SQL backend renders; it must mean exactly what visibility means.
        let pool = ["a", "b", "c"];
        let subsets: Vec<Vec<Target>> = (0..8u8)
            .map(|m| {
                pool.iter()
                    .enumerate()
                    .filter(|(i, _)| m & (1 << i) != 0)
                    .map(|(_, s)| t(s))
                    .collect()
            })
            .collect();
        let roles = || {
            subsets
                .iter()
                .map(|g| Role::Ven {
                    client_id: ClientId::new("c").unwrap(),
                    grant: Grant::from_targets(g.clone()),
                })
                .chain([Role::BusinessLogic, Role::Anonymous])
        };
        for role in roles() {
            for wanted in &subsets {
                let access = Access::list(role.clone(), wanted.clone());
                for targets in &subsets {
                    for nested in [
                        vec![],
                        vec![ts(&["a", "b"])],
                        vec![ts(&["c"]), ts(&["a", "c"])],
                    ] {
                        let object = Targeting {
                            targets,
                            nested: &nested,
                        };
                        let shown = access.visible(object);
                        assert_eq!(access.target_filter().admits(object), shown.is_some());
                        // And a VEN is never shown a string outside its grant.
                        if let (Some(v), Role::Ven { grant, .. }) = (&shown, &role) {
                            assert!(
                                v.targets
                                    .iter()
                                    .chain(v.nested.iter().flatten())
                                    .all(|t| grant.contains(t))
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_owner_filter_agrees_with_owns() {
        let mine = ClientId::new("ven-client").unwrap();
        let theirs = ClientId::new("other").unwrap();
        for access in [
            Access::list(Role::BusinessLogic, vec![]),
            Access::list(ven(&[]), vec![]),
            Access::list(Role::Anonymous, vec![]),
        ] {
            for owner in [None, Some(&mine), Some(&theirs)] {
                assert_eq!(access.owner_filter().admits(owner), access.owns(owner));
            }
        }
    }

    #[test]
    fn a_grant_is_the_union_of_ven_and_resource_targets() {
        let mut index = GrantIndex::new();
        let c = ClientId::new("c1").unwrap();
        index.add(&c, [t("ven_0999"), t("group1")]);
        index.add(&c, [t("areaX"), t("group1")]);
        assert_eq!(
            index.get(&c).targets(),
            &[t("areaX"), t("group1"), t("ven_0999")]
        );
    }
}
