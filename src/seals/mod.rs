//! Sealed models: the [`Sealable`] trait a host model implements, its seal definitions, and the
//! results of sealing and verifying (PHP's `Definition`, `HasSeals` and the seal DTOs).

pub(crate) mod engine;
pub mod ledger;

use laravel::model::Model;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::canonical::{Raw, SealType};
use crate::config::SentinelConfig;
use crate::enums::{Algorithm, Reaction, SealEvent, TamperedWritePolicy, VerificationContext, VerificationStatus};
use crate::error::SentinelError;
use crate::support::identifiers;

/// A computed field: derived from the model, not a column.
pub type Computed<M> = fn(&M) -> Raw;

/// A seal's scope (a tenant, an owner): bound into the document.
pub type Scope<M> = fn(&M) -> Option<String>;

/// A model whose rows are sealed. Declare its seals; the columns are read through the model's
/// own metadata.
///
/// ```ignore
/// impl Sealable for Invoice {
///     fn seals(seals: &mut Seals<Self>) {
///         seals.seal("financial").string(&["status"]).decimal("amount", 2).boolean(&["paid"]);
///     }
/// }
/// ```
pub trait Sealable: Model {
    /// The soft-delete column (PHP's `getDeletedAtColumn()`): a soft delete through
    /// [`crate::trash`] writes it, and the seals that cover it are re-sealed.
    const DELETED_AT: &'static str = "deleted_at";

    /// Declares the model's seals (the first one is the default).
    fn seals(seals: &mut Seals<Self>);
}

/// The seals a model declares.
pub struct Seals<M> {
    declared: Vec<SealDefinition<M>>,
}

impl<M> Seals<M> {
    /// Declares (or returns) the seal `name`.
    pub fn seal(&mut self, name: &str) -> &mut SealDefinition<M> {
        if let Some(position) = self.declared.iter().position(|seal| seal.name == name) {
            self.declared[position]
                .problems
                .push(format!("the seal [{name}] is declared twice"));
            return &mut self.declared[position];
        }
        self.declared.push(SealDefinition::new(name));
        let last = self.declared.len() - 1;
        &mut self.declared[last]
    }
}

/// One seal's definition: its fields, ring and policies.
pub struct SealDefinition<M> {
    name: String,
    attributes: Vec<(String, SealType)>,
    computed: Vec<(String, Computed<M>, SealType)>,
    ring: Option<String>,
    accept_rings: Vec<String>,
    algorithms: Option<Vec<Algorithm>>,
    strict: bool,
    auto: bool,
    field_tags: Option<bool>,
    scope: Option<Scope<M>>,
    on_tampered_write: Option<TamperedWritePolicy>,
    retrieve: Retrieve,
    problems: Vec<String>,
}

impl<M> SealDefinition<M> {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            attributes: Vec::new(),
            computed: Vec::new(),
            ring: None,
            accept_rings: Vec::new(),
            algorithms: None,
            strict: true,
            auto: true,
            field_tags: None,
            scope: None,
            on_tampered_write: None,
            retrieve: Retrieve::Off,
            problems: Vec::new(),
        }
    }

    fn typed(&mut self, columns: &[&str], kind: SealType) -> &mut Self {
        for column in columns {
            if let Some(entry) = self.attributes.iter_mut().find(|(name, _)| name == column) {
                entry.1 = kind;
            } else {
                self.attributes.push(((*column).to_owned(), kind));
            }
        }
        self
    }

    /// Columns typed by their value at sealing time (`auto`).
    pub fn attributes(&mut self, columns: &[&str]) -> &mut Self {
        for column in columns {
            if self.attributes.iter().any(|(name, _)| name == column) {
                self.problems
                    .push(format!("seal [{}] lists the field [a:{column}] twice", self.name));
            } else {
                self.attributes.push(((*column).to_owned(), SealType::Auto));
            }
        }
        self
    }

    /// String columns.
    pub fn string(&mut self, columns: &[&str]) -> &mut Self {
        self.typed(columns, SealType::String)
    }

    /// Integer columns.
    pub fn integer(&mut self, columns: &[&str]) -> &mut Self {
        self.typed(columns, SealType::Integer)
    }

    /// Boolean columns.
    pub fn boolean(&mut self, columns: &[&str]) -> &mut Self {
        self.typed(columns, SealType::Boolean)
    }

    /// A decimal column with `scale` (0..=30) digits.
    pub fn decimal(&mut self, column: &str, scale: u8) -> &mut Self {
        self.scaled(column, scale, SealType::Decimal(scale))
    }

    /// A float column rounded to `scale` (0..=30) digits.
    pub fn float(&mut self, column: &str, scale: u8) -> &mut Self {
        self.scaled(column, scale, SealType::Float(scale))
    }

    fn scaled(&mut self, column: &str, scale: u8, kind: SealType) -> &mut Self {
        if scale > SealType::MAX_SCALE {
            self.problems.push(format!(
                "seal [{}] declares [a:{column}] with scale {scale}; use 0..{}",
                self.name,
                SealType::MAX_SCALE
            ));
            return self;
        }
        self.typed(&[column], kind)
    }

    /// Date-time columns (UTC, microseconds).
    pub fn datetime(&mut self, columns: &[&str]) -> &mut Self {
        self.typed(columns, SealType::DateTime)
    }

    /// Date columns.
    pub fn date(&mut self, columns: &[&str]) -> &mut Self {
        self.typed(columns, SealType::Date)
    }

    /// JSON columns (canonicalized).
    pub fn json(&mut self, columns: &[&str]) -> &mut Self {
        self.typed(columns, SealType::Json)
    }

    /// Binary columns.
    pub fn binary(&mut self, columns: &[&str]) -> &mut Self {
        self.typed(columns, SealType::Binary)
    }

    /// A computed field `c:<name>` (typed `auto` unless `kind` is given).
    pub fn computed(&mut self, name: &str, resolver: Computed<M>, kind: Option<SealType>) -> &mut Self {
        if self.computed.iter().any(|(declared, _, _)| declared == name) {
            self.problems.push(format!(
                "seal [{}] declares the computed field [c:{name}] twice",
                self.name
            ));
            return self;
        }
        self.computed
            .push((name.to_owned(), resolver, kind.unwrap_or(SealType::Auto)));
        self
    }

    /// Seals with this ring (the default ring otherwise).
    pub fn ring(&mut self, ring: &str) -> &mut Self {
        self.ring = Some(ring.to_owned());
        self
    }

    /// Also verifies seals made with these rings.
    pub fn accept_rings(&mut self, rings: &[&str]) -> &mut Self {
        self.accept_rings = rings.iter().map(|ring| (*ring).to_owned()).collect();
        self
    }

    /// Only these algorithms (every one the ring allows otherwise).
    pub fn algorithms(&mut self, algorithms: &[Algorithm]) -> &mut Self {
        self.algorithms = Some(algorithms.to_vec());
        self
    }

    /// A missing seal fails verification (the default).
    pub const fn strict(&mut self) -> &mut Self {
        self.strict = true;
        self
    }

    /// A missing seal verifies as `unsealed`.
    pub const fn lenient(&mut self) -> &mut Self {
        self.strict = false;
        self
    }

    /// `persist` seals it (the default).
    pub const fn auto(&mut self) -> &mut Self {
        self.auto = true;
        self
    }

    /// Only an explicit `seal()` seals it.
    pub const fn manual(&mut self) -> &mut Self {
        self.auto = false;
        self
    }

    /// Stores per-field tags (`SENTINEL_FIELD_TAGS` otherwise).
    pub const fn field_tags(&mut self, enabled: bool) -> &mut Self {
        self.field_tags = Some(enabled);
        self
    }

    /// Binds a scope (a tenant) into the document.
    pub fn scope(&mut self, resolver: Scope<M>) -> &mut Self {
        self.scope = Some(resolver);
        self
    }

    /// Verify the seal whenever the model is loaded through [`crate::retrieve`] (PHP's
    /// `verifyOnRetrieve()`); `reaction` overrides `SENTINEL_RETRIEVE_REACTION`.
    pub const fn verify_on_retrieve(&mut self, reaction: Option<Reaction>) -> &mut Self {
        self.retrieve = Retrieve::On(reaction);
        self
    }

    /// What a write to a tampered row does (`SENTINEL_ON_TAMPERED_WRITE` otherwise).
    pub const fn on_tampered_write(&mut self, policy: TamperedWritePolicy) -> &mut Self {
        self.on_tampered_write = Some(policy);
        self
    }
}

/// Whether a seal is verified on retrieve, and with which reaction (`None`: the configured one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retrieve {
    Off,
    On(Option<Reaction>),
}

/// One field of a compiled seal.
pub(crate) struct Field<M> {
    pub name: String,
    pub kind: SealType,
    pub column: Option<String>,
    pub resolver: Option<Computed<M>>,
}

/// A checked seal definition.
pub(crate) struct Compiled<M> {
    pub name: String,
    pub fields: Vec<Field<M>>,
    pub ring: String,
    pub accept_rings: Vec<String>,
    pub algorithms: Vec<Algorithm>,
    pub strict: bool,
    pub auto: bool,
    pub field_tags: bool,
    pub scope: Option<Scope<M>>,
    pub policy: TamperedWritePolicy,
    /// Verified on retrieve, with this reaction (`None`: the configured one).
    pub retrieve: Retrieve,
}

impl<M> Compiled<M> {
    pub fn columns(&self) -> Vec<&str> {
        self.fields.iter().filter_map(|field| field.column.as_deref()).collect()
    }

    pub fn has_computed(&self) -> bool {
        self.fields.iter().any(|field| field.resolver.is_some())
    }

    pub fn manifest(&self) -> Vec<(String, String)> {
        self.fields
            .iter()
            .map(|field| (field.name.clone(), field.kind.tag()))
            .collect()
    }

    pub fn accepts_ring(&self, ring: &str) -> bool {
        ring == self.ring || self.accept_rings.iter().any(|accepted| accepted == ring)
    }

    pub fn allows(&self, algorithm: Algorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }

    pub fn rings(&self) -> Vec<String> {
        let mut rings = vec![self.ring.clone()];
        rings.extend(self.accept_rings.iter().cloned());
        rings
    }
}

/// Compiles and checks a model's seal definitions (PHP's `DefinitionRegistry`).
#[allow(clippy::too_many_lines)] // every check PHP's `DefinitionRegistry` makes, in its order
pub(crate) fn compile<M: Sealable>(config: &SentinelConfig) -> Result<Vec<Compiled<M>>, SentinelError> {
    let mut seals = Seals { declared: Vec::new() };
    M::seals(&mut seals);
    let mut problems = Vec::new();
    if seals.declared.is_empty() {
        problems.push("it declares no seals".to_owned());
    }
    let key_name = M::META.key.name();
    let signature_rings = config.signature_rings();
    let mut compiled = Vec::new();
    for declared in seals.declared {
        let name = declared.name.clone();
        if !identifiers::is_seal(&name) {
            problems.push(format!(
                "the seal name [{name}] is invalid; use [a-z][a-z0-9_.-]{{0,63}}"
            ));
            continue;
        }
        let before = problems.len();
        problems.extend(declared.problems.iter().cloned());
        let mut fields = Vec::new();
        for (column, kind) in &declared.attributes {
            if !identifiers::is_column(column) {
                problems.push(format!("seal [{name}] lists an invalid column [{column}]"));
                continue;
            }
            if column == key_name {
                problems.push(format!(
                    "seal [{name}] lists the primary key [{column}]; it is already bound as the document id"
                ));
                continue;
            }
            if !M::META.columns.iter().any(|field| field.name == column) {
                problems.push(format!("seal [{name}] lists the unknown column [{column}]"));
                continue;
            }
            fields.push(Field {
                name: format!("a:{column}"),
                kind: *kind,
                column: Some(column.clone()),
                resolver: None,
            });
        }
        for (computed, resolver, kind) in &declared.computed {
            if !identifiers::is_computed(computed) {
                problems.push(format!("seal [{name}] declares an invalid computed name [{computed}]"));
                continue;
            }
            fields.push(Field {
                name: format!("c:{computed}"),
                kind: *kind,
                column: None,
                resolver: Some(*resolver),
            });
        }
        if fields.is_empty() && problems.len() == before {
            problems.push(format!("seal [{name}] has no fields"));
        }
        let ring = declared.ring.clone().unwrap_or_else(|| config.default_ring.clone());
        let algorithms = match config.rings.0.get(&ring) {
            None => {
                problems.push(format!("seal [{name}] uses the unknown ring [{ring}]"));
                None
            }
            Some(settings) => match &declared.algorithms {
                None => Some(settings.algorithms.clone()),
                Some(list) if list.is_empty() => {
                    problems.push(format!("seal [{name}] allows no algorithm"));
                    None
                }
                Some(list) => {
                    for algorithm in list {
                        if !settings.allows(*algorithm) {
                            problems.push(format!(
                                "seal [{name}] allows [{algorithm}], which ring [{ring}] does not"
                            ));
                        }
                    }
                    let mut unique: Vec<Algorithm> = Vec::new();
                    for algorithm in list {
                        if !unique.contains(algorithm) {
                            unique.push(*algorithm);
                        }
                    }
                    Some(unique)
                }
            },
        };
        if signature_rings.contains(&ring) {
            problems.push(format!(
                "seal [{name}] uses the ring [{ring}], which HTTP message signatures use"
            ));
        }
        for accepted in &declared.accept_rings {
            if *accepted == ring {
                problems.push(format!("seal [{name}] lists its own ring [{ring}] in accept_rings()"));
            } else if !config.rings.0.contains_key(accepted) {
                problems.push(format!("seal [{name}] accepts the unknown ring [{accepted}]"));
            } else if signature_rings.contains(accepted) {
                problems.push(format!(
                    "seal [{name}] accepts the ring [{accepted}], which HTTP message signatures use"
                ));
            }
        }
        if compiled.iter().any(|seal: &Compiled<M>| seal.name == name) {
            problems.push(format!("the seal [{name}] is declared twice"));
        }
        let Some(algorithms) = algorithms else { continue };
        if problems.len() != before {
            continue;
        }
        fields.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        compiled.push(Compiled {
            name,
            fields,
            ring,
            accept_rings: declared.accept_rings.clone(),
            algorithms,
            strict: declared.strict,
            auto: declared.auto,
            field_tags: declared.field_tags.unwrap_or(config.field_tags.0),
            scope: declared.scope,
            policy: declared
                .on_tampered_write
                .unwrap_or_else(|| config.tampered_write_policy()),
            retrieve: declared.retrieve,
        });
    }
    if problems.is_empty() {
        Ok(compiled)
    } else {
        Err(SentinelError::InvalidSealDefinition(format!(
            "The seals of [{}] are invalid: {}.",
            M::META.morph,
            problems.join("; ")
        )))
    }
}

/// The seal `name` of `M`, or its first seal.
pub(crate) fn definition<M: Sealable>(
    config: &SentinelConfig,
    name: Option<&str>,
) -> Result<Compiled<M>, SentinelError> {
    let mut seals = compile::<M>(config)?;
    let position = match name {
        None => Some(0),
        Some(name) => seals.iter().position(|seal| seal.name == name),
    };
    match position {
        Some(position) if position < seals.len() => Ok(seals.swap_remove(position)),
        _ => Err(SentinelError::InvalidSealDefinition(format!(
            "[{}] declares no seal [{}].",
            M::META.morph,
            name.unwrap_or_default()
        ))),
    }
}

/// A seal written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SealResult {
    /// The morph type.
    pub sealable_type: String,
    /// The key.
    pub sealable_id: crate::HostKey,
    /// The seal.
    pub seal: String,
    /// Its version.
    pub version: i64,
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// When.
    pub sealed_at: Timestamp,
    /// What happened.
    pub event: SealEvent,
    /// The ledger entry written.
    pub ledger_entry_id: Option<i64>,
}

/// A verification verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationResult {
    /// The verdict.
    pub status: VerificationStatus,
    /// Why (`mac`, `computed`, `never_sealed`, …).
    pub reason: Option<String>,
    /// The morph type.
    pub sealable_type: String,
    /// The key.
    pub sealable_id: crate::HostKey,
    /// The seal.
    pub seal: String,
    /// The seal's version.
    pub version: Option<i64>,
    /// The ledger's version, when it disagrees.
    pub ledger_version: Option<i64>,
    /// The ring of the seal.
    pub ring: Option<String>,
    /// The key id of the seal.
    pub key_id: Option<String>,
    /// The algorithm.
    pub algorithm: Option<Algorithm>,
    /// When it was sealed.
    pub sealed_at: Option<Timestamp>,
    /// The fields that changed (with field tags).
    pub changed_attributes: Option<Vec<String>>,
    /// Where it was checked.
    pub context: VerificationContext,
    /// Whether `outdated` counts as intact.
    pub outdated_is_intact: bool,
}

impl VerificationResult {
    /// Whether the row is intact.
    pub const fn is_intact(&self) -> bool {
        self.status.is_intact(self.outdated_is_intact)
    }

    /// Whether only computed fields drifted.
    pub fn only_computed_changed(&self) -> bool {
        self.status == VerificationStatus::Tampered && self.reason.as_deref() == Some("computed")
    }

    /// The changed columns (without `a:`).
    pub fn changed_columns(&self) -> Vec<String> {
        self.changed_attributes
            .iter()
            .flatten()
            .filter_map(|name| name.strip_prefix("a:").map(str::to_owned))
            .collect()
    }
}

/// An acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AcknowledgementResult {
    /// Whether a new seal was written (`false`: the row was intact).
    pub acknowledged: bool,
    /// The verdict before.
    pub before: VerificationResult,
    /// The new seal.
    pub seal: Option<SealResult>,
}

/// The stored seal of a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SealRecord {
    /// The seal.
    pub seal: String,
    /// The version.
    pub version: i64,
    /// The ring.
    pub ring: String,
    /// The key id.
    pub key_id: String,
    /// The algorithm.
    pub algorithm: String,
    /// The last event.
    pub event: SealEvent,
    /// When.
    pub sealed_at: Timestamp,
    /// Who sealed it (morph type).
    pub sealed_by_type: Option<String>,
    /// Who sealed it (key).
    pub sealed_by_id: Option<crate::ActorKey>,
    /// Why.
    pub reason: Option<String>,
}

/// Who acts: an acknowledgement or unseal may be refused by the host's
/// [`AcknowledgementPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcknowledgeRequest {
    /// The morph type.
    pub sealable_type: String,
    /// The key.
    pub sealable_id: crate::HostKey,
    /// The seal.
    pub seal: String,
    /// Why.
    pub reason: String,
    /// Who.
    pub actor: Option<package_toolkit_for_rust_laravel::reference::ModelRef>,
}

/// Decides whether an actor may acknowledge tampering or unseal. The host binds one in the
/// container; without it everyone may.
#[package_toolkit_for_rust_laravel::async_trait]
pub trait AcknowledgementPolicy: Send + Sync {
    /// `None` to allow, `Some(why)` to refuse.
    async fn authorize(&self, request: &AcknowledgeRequest) -> Option<String>;
}
