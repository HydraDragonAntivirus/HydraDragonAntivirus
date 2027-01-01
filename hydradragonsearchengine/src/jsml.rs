//! JavaScript machine learning + static deobfuscation.
//!
//! * `js_trees.bin`       - the HydraDragon JS model (48 features, threshold 0.90),
//!                          scored with the engine's own extractor and tree
//!                          evaluator from `openedr_static`.
//! * `hydradragonjsdeob`  - static deobfuscation (P.A.C.K.E.R. unpacking,
//!                          folding, propagation). Nothing is executed.
//!
//! A payload is scored before and after deobfuscation; the higher probability
//! wins, so packed obfuscated scripts cannot hide from the model.

use openedr_static::ml::js_features::extract_js_features;
use openedr_static::ml::tree_model::TreeEnsembleModel;
use std::path::Path;

pub struct JsModel {
    trees: TreeEnsembleModel,
}

impl JsModel {
    pub fn load(path: &Path) -> Option<JsModel> {
        TreeEnsembleModel::from_bin_file(path).map(|trees| JsModel { trees })
    }

    /// Malicious probability for JS source. `None` when the extractor rejects
    /// the input (not parseable JS) - the same rule the engine uses.
    pub fn probability(&self, source: &str) -> Option<f32> {
        let features = extract_js_features(source)?;
        Some(self.trees.predict_probability(&features.to_array()))
    }
}

#[derive(Debug, Clone, Default)]
pub struct JsAnalysis {
    pub raw_probability: Option<f32>,
    pub deob_probability: Option<f32>,
    pub best_probability: f32,
    pub deobfuscated: bool,
    pub deob_bytes: usize,
    pub iterations: usize,
    pub modifications: usize,
    pub converged: bool,
    pub error: Option<String>,
}

/// Static deobfuscation (no execution, no network).
pub fn deobfuscate(source: &str) -> Option<String> {
    use hydradragonjsdeob::engine::api::JSDeobfuscator;
    match JSDeobfuscator::new().deobfuscate(source) {
        Ok(r) if !r.code.is_empty() && r.code != source => Some(r.code),
        _ => None,
    }
}

/// Full JS analysis: model on the raw source, deobfuscate, model again.
pub fn analyze(source: &str, model: Option<&JsModel>) -> JsAnalysis {
    let mut out = JsAnalysis::default();

    if let Some(m) = model {
        out.raw_probability = m.probability(source);
    }

    match deobfuscate(source) {
        Some(code) => {
            out.deobfuscated = true;
            out.deob_bytes = code.len();
            if let Some(m) = model {
                out.deob_probability = m.probability(&code);
            }
        }
        None => {}
    }

    out.best_probability = out
        .raw_probability
        .unwrap_or(0.0)
        .max(out.deob_probability.unwrap_or(0.0));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deobfuscates_packer_stub() {
        // A tiny Dean Edwards P.A.C.K.E.R. style stub: unpacking must change it.
        let packed = r#"eval(function(p,a,c,k,e,d){e=function(c){return c};if(!''.replace(/^/,String)){while(c--){d[c]=k[c]||c}k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1};while(c--){if(k[c]){p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c])}}return p}('0 1=2;',3,3,'var|a|1'.split('|'),0,{}))"#;
        let res = analyze(packed, None);
        assert!(res.deobfuscated, "packer stub should unpack");
        assert!(res.deob_bytes > 0);
    }

    #[test]
    fn plain_script_is_unchanged() {
        let res = analyze("var a = 1; console.log(a);", None);
        assert!(!res.deobfuscated);
    }
}
