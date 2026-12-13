//! W3C PROV relations, so an MPP lineage DAG is losslessly exportable to PROV-O
//! (see `RELATED_WORK.md` §1, `NOVELTY_HYPOTHESES.md` H-D2).

use serde::{Deserialize, Serialize};

/// The PROV relation a parent edge expresses.
///
/// MPP edges point child → parent; the relation names the kind of derivation. The subset
/// here is what agent data-flow needs; the full PROV relation set can be added later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Relation {
    /// PROV `wasDerivedFrom`: the child is a transformation/derivation of the parent.
    #[serde(rename = "wasDerivedFrom")]
    WasDerivedFrom,
    /// PROV `used`: the parent was an input consumed by the activity that made the child.
    #[serde(rename = "used")]
    Used,
    /// Analogue of C2PA `inputTo`: the parent was material fed to a generative model.
    #[serde(rename = "inputTo")]
    InputTo,
}

impl Relation {
    /// The PROV-O property IRI this relation maps to on export.
    pub fn prov_iri(self) -> &'static str {
        match self {
            Relation::WasDerivedFrom => "http://www.w3.org/ns/prov#wasDerivedFrom",
            Relation::Used => "http://www.w3.org/ns/prov#used",
            // inputTo has no exact PROV property; exported as a qualified wasDerivedFrom.
            Relation::InputTo => "http://www.w3.org/ns/prov#wasDerivedFrom",
        }
    }
}
