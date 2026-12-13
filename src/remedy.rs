use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::Error;
use crate::pb;

/// Params from the healer: a JSON object. Numbers arrive as `f64`.
pub type Params = serde_json::Map<String, serde_json::Value>;
/// What `apply` returns so `rollback` can undo it. Build it with [`undo`].
pub type Undo = Arc<dyn Any + Send + Sync>;
/// The error a remedy returns.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub(crate) type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
pub(crate) type ApplyFn = Arc<dyn Fn(Params) -> BoxFuture<Result<Undo, BoxError>> + Send + Sync>;
pub(crate) type RollbackFn = Arc<dyn Fn(Undo) -> BoxFuture<Result<(), BoxError>> + Send + Sync>;
pub(crate) type ValidateFn = Arc<dyn Fn(&Params) -> Result<(), String> + Send + Sync>;

/// Wraps a value as undo data.
pub fn undo<T: Any + Send + Sync>(value: T) -> Undo {
    Arc::new(value)
}

/// Whether a remedy can be undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reversibility {
    /// `rollback` restores the previous state.
    #[default]
    Reversible,
    /// A different action restores the effect.
    Compensatable,
    /// Can't be undone.
    ForwardOnly,
}

/// How much a remedy can affect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlastRadius {
    #[default]
    Process,
    Subtree,
    Application,
    Node,
    External,
}

/// Which part of the estate a remedy acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Domain {
    #[default]
    App,
    Infra,
    Ops,
}

/// One typed, validated action the healer may ask this service to run.
///
/// ```
/// let r = heals::Remedy::new("flush_cache", "Flush the stock cache.")
///     .level(2)
///     .apply(|_params| async { Ok(heals::undo(())) })
///     .rollback(|_undo| async { Ok(()) });
/// ```
#[derive(Clone)]
pub struct Remedy {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) level: u32,
    pub(crate) reversibility: Reversibility,
    pub(crate) blast_radius: BlastRadius,
    pub(crate) domain: Domain,
    pub(crate) validate: Option<ValidateFn>,
    pub(crate) apply: Option<ApplyFn>,
    pub(crate) rollback: Option<RollbackFn>,
}

impl Remedy {
    /// A remedy named `name`. It still needs [`Remedy::apply`], and
    /// [`Remedy::rollback`] unless it is forward-only.
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Remedy {
            name: name.into(),
            description: description.into(),
            level: 1,
            reversibility: Reversibility::default(),
            blast_radius: BlastRadius::default(),
            domain: Domain::default(),
            validate: None,
            apply: None,
            rollback: None,
        }
    }

    /// The remedy that does nothing, for `heals doctor --smoke`: a real heal,
    /// end to end (signal, incident, a signed step applied here, verified,
    /// kept), that changes nothing in the service. Opt-in: register it to
    /// offer it.
    ///
    /// ```
    /// # let probe = heals::Probe::new(heals::Config::new("checkout", "127.0.0.1:7443")).unwrap();
    /// probe.remedy(heals::Remedy::smoke_noop()).unwrap();
    /// ```
    ///
    /// It has the descriptor every heals probe gives it: `smoke_noop`,
    /// level 0, reversible, domain `Ops`, blast radius `Process`. It takes
    /// no params, and its undo does nothing either. The healer proposes it
    /// only through its built-in `heals/smoke` runbook, which only its own
    /// smoke signal triggers.
    pub fn smoke_noop() -> Self {
        Remedy::new(
            "smoke_noop",
            "Do nothing: the heals doctor --smoke heal. Changes nothing.",
        )
        .level(0)
        .reversibility(Reversibility::Reversible)
        .blast_radius(BlastRadius::Process)
        .domain(Domain::Ops)
        .validate(|params| {
            if params.is_empty() {
                Ok(())
            } else {
                Err("smoke_noop takes no params".into())
            }
        })
        .apply(|_| async { Ok(undo(())) })
        .rollback(|_| async { Ok(()) })
    }

    /// 0 to 4; the healer's policy gate uses it, with reversibility.
    pub fn level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    pub fn reversibility(mut self, r: Reversibility) -> Self {
        self.reversibility = r;
        self
    }

    pub fn blast_radius(mut self, b: BlastRadius) -> Self {
        self.blast_radius = b;
        self
    }

    pub fn domain(mut self, d: Domain) -> Self {
        self.domain = d;
        self
    }

    /// Checks params and changes nothing.
    pub fn validate<F>(mut self, f: F) -> Self
    where
        F: Fn(&Params) -> Result<(), String> + Send + Sync + 'static,
    {
        self.validate = Some(Arc::new(f));
        self
    }

    /// Acts, and returns what `rollback` needs (see [`undo`]).
    pub fn apply<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(Params) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Undo, BoxError>> + Send + 'static,
    {
        self.apply = Some(Arc::new(move |p| Box::pin(f(p))));
        self
    }

    /// Undoes an `apply`.
    pub fn rollback<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(Undo) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        self.rollback = Some(Arc::new(move |u| Box::pin(f(u))));
        self
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        let fail = |m: &str| Err(Error::Remedy(format!("{:?}: {m}", self.name)));
        if self.name.is_empty() {
            return Err(Error::Remedy("a remedy needs a name".into()));
        }
        if self.level > 4 {
            return fail("level must be 0 to 4");
        }
        if self.description.is_empty() {
            return fail("needs a description");
        }
        if self.apply.is_none() {
            return fail("needs apply");
        }
        if self.reversibility != Reversibility::ForwardOnly && self.rollback.is_none() {
            return fail("can be undone, so it needs rollback");
        }
        Ok(())
    }

    pub(crate) fn descriptor(&self) -> pb::RemedyDescriptor {
        pb::RemedyDescriptor {
            name: self.name.clone(),
            domain: match self.domain {
                Domain::App => pb::Domain::App,
                Domain::Infra => pb::Domain::Infra,
                Domain::Ops => pb::Domain::Ops,
            } as i32,
            level: self.level,
            reversibility: match self.reversibility {
                Reversibility::Reversible => pb::Reversibility::Reversible,
                Reversibility::Compensatable => pb::Reversibility::Compensatable,
                Reversibility::ForwardOnly => pb::Reversibility::ForwardOnly,
            } as i32,
            blast_radius: match self.blast_radius {
                BlastRadius::Process => pb::BlastRadius::Process,
                BlastRadius::Subtree => pb::BlastRadius::Subtree,
                BlastRadius::Application => pb::BlastRadius::Application,
                BlastRadius::Node => pb::BlastRadius::Node,
                BlastRadius::External => pb::BlastRadius::External,
            } as i32,
            description: self.description.clone(),
            params_schema: String::new(),
        }
    }
}
