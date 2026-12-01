//! The contract's callable surface (ABI).
//!
//! Rules that report "any account can call this" need to know which
//! functions an account can actually call. On NEAR the ABI is:
//!
//! - `pub` methods of `#[near]` / `#[near_bindgen]` impl blocks (the macro
//!   registers the exported methods), and
//! - free functions exported raw through `#[no_mangle]`, in any spelling
//!   (`#[unsafe(no_mangle)]`, `#[cfg_attr(target_arch = "wasm32",
//!   unsafe(no_mangle))]`).
//!
//! `pub(crate)` and private methods, plain (non-`#[near]`) impls, free
//! helper functions, and `#[cfg(test)]` modules are internal: an attacker
//! cannot reach them directly, so ABI-targeting rules skip them. A v0.2
//! cross-function call graph will trace internal helpers to their exported
//! wrappers; until then an internal helper's bug surfaces only when the
//! exported wrapper shares the vulnerable shape.
//!
//! v0.2.0: items gated `#[cfg(feature = "X")]` are internal the same way
//! when `X` is declared in the crate manifest's `[features]` table and
//! absent from its `default` features: a default or release build (no
//! `--features`) compiles them out (the LiNEAR `set_epoch_height`
//! class, issue #83). Conservative defaults: no parsed manifest, no
//! `[features]` table, an undeclared feature, or a compound gate
//! (`all`/`any`/`target_*`) keeps the item on the callable surface.

use std::collections::HashSet;

use syn::visit::Visit;

/// Which functions in a parsed file are on the callable surface, keyed by
/// the span start of the `fn` ident.
#[derive(Debug, Default)]
pub struct AbiIndex {
    exported: HashSet<(usize, usize)>,
}

impl AbiIndex {
    pub fn build(ast: &syn::File, features: Option<&FeatureTable>) -> Self {
        let mut exported = HashSet::new();
        let mut collector = AbiCollector {
            exported: &mut exported,
            in_test_cfg: false,
            features,
        };
        collector.visit_file(ast);
        Self { exported }
    }

    /// Is this `fn` ident on the callable surface?
    pub fn is_exported(&self, ident: &proc_macro2::Ident) -> bool {
        let start = ident.span().start();
        self.exported.contains(&(start.line, start.column))
    }
}

/// A crate manifest's `[features]` table as the ABI gate reads it:
/// which features are declared, and which are enabled by default.
///
/// `parse` returns `None` for no manifest text, an unparseable
/// manifest, or no `[features]` table: the conservative default gates
/// nothing.
#[derive(Debug, Default)]
pub struct FeatureTable {
    declared: HashSet<String>,
    default: HashSet<String>,
}

impl FeatureTable {
    /// Parse a `Cargo.toml` manifest. The `default` key inside
    /// `[features]` is the defaults list, not a gate: it never enters
    /// `declared` (so `#[cfg(feature = "default")]`, always true in a
    /// default build, is never credited as a gate).
    pub fn parse(manifest: &str) -> Option<Self> {
        let table = manifest.parse::<toml::Table>().ok()?;
        let features = table.get("features")?.as_table()?;
        let declared: HashSet<String> = features
            .keys()
            .filter(|name| name.as_str() != "default")
            .cloned()
            .collect();
        let default = features
            .get("default")
            .and_then(|value| value.as_array())
            .map(|array| {
                array
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Some(Self { declared, default })
    }

    /// Would a `#[cfg(feature = "X")]` item be compiled out of a
    /// default (no `--features`) build? Only when `X` is declared and
    /// not default.
    pub fn gates_out(&self, feature: &str) -> bool {
        self.declared.contains(feature) && !self.default.contains(feature)
    }
}

/// The `X` of a `#[cfg(feature = "X")]` attribute, when the attribute is
/// exactly that shape. `not`, `all`, `any`, `target_*`, and every other
/// spelling return `None`: those items stay on the ABI.
fn cfg_feature_name(attr: &syn::Attribute) -> Option<String> {
    if !attr.path().is_ident("cfg") {
        return None;
    }
    let syn::Meta::List(list) = &attr.meta else {
        return None;
    };
    let syn::Meta::NameValue(name_value) = syn::parse2::<syn::Meta>(list.tokens.clone()).ok()?
    else {
        return None;
    };
    if !name_value.path.is_ident("feature") {
        return None;
    }
    let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Str(lit),
        ..
    }) = &name_value.value
    else {
        return None;
    };
    Some(lit.value())
}

struct AbiCollector<'a> {
    exported: &'a mut HashSet<(usize, usize)>,
    /// Inside a `#[cfg(test)]` module; test fns are never ABI.
    in_test_cfg: bool,
    /// The crate manifest's feature table, when one was parsed. `None`
    /// keeps v0.1 semantics: nothing is gated out.
    features: Option<&'a FeatureTable>,
}

impl AbiCollector<'_> {
    fn insert(&mut self, ident: &proc_macro2::Ident) {
        let start = ident.span().start();
        self.exported.insert((start.line, start.column));
    }

    /// Is the item compiled out of default builds by a non-default
    /// feature gate? Only `#[cfg(feature = "X")]` with `X` declared and
    /// not default; any other gate shape stays on the ABI.
    fn gated_out(&self, attrs: &[syn::Attribute]) -> bool {
        let Some(features) = self.features else {
            return false;
        };
        attrs
            .iter()
            .any(|attr| cfg_feature_name(attr).is_some_and(|name| features.gates_out(&name)))
    }
}

impl<'ast> Visit<'ast> for AbiCollector<'_> {
    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        // Exported impl: `#[near]` (near-sdk v2) or `#[near_bindgen]` (v1).
        // Methods of such an impl are registered on the ABI; trait impls
        // (`impl Trait for X`) are treated the same way. Trait methods have
        // no visibility modifier at the AST level (they inherit the trait's
        // publicity), so a trait impl exports every method; an inherent impl
        // still requires `pub`.
        if !self.in_test_cfg && !attrs_cfg_test(&item.attrs) && impl_is_near(item) {
            let is_trait_impl = item.trait_.is_some();
            for impl_item in &item.items {
                if let syn::ImplItem::Fn(fn_item) = impl_item {
                    let public = matches!(fn_item.vis, syn::Visibility::Public(_))
                        || (is_trait_impl && matches!(fn_item.vis, syn::Visibility::Inherited));
                    if public && !self.gated_out(&fn_item.attrs) {
                        self.insert(&fn_item.sig.ident);
                    }
                }
            }
        }
        syn::visit::visit_item_impl(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        // Free functions reach the ABI only through a raw no-mangle export.
        if !self.in_test_cfg
            && !attrs_cfg_test(&item.attrs)
            && !self.gated_out(&item.attrs)
            && item.attrs.iter().any(attr_is_no_mangle)
        {
            self.insert(&item.sig.ident);
        }
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let saved = self.in_test_cfg;
        if attrs_cfg_test(&item.attrs) {
            self.in_test_cfg = true;
        }
        syn::visit::visit_item_mod(self, item);
        self.in_test_cfg = saved;
    }
}

/// `#[near]` / `#[near_bindgen]` impl block (the path's last segment).
fn impl_is_near(item: &syn::ItemImpl) -> bool {
    item.attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "near" || segment.ident == "near_bindgen")
    })
}

/// A `#[cfg(...test...)]` attribute.
fn attrs_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| attr.path().is_ident("cfg") && format!("{:?}", attr.meta).contains("test"))
}

/// `#[no_mangle]`, `#[unsafe(no_mangle)]`, or a `#[cfg_attr(...)]` that
/// enables one: the raw-export spellings near-sdk contracts use.
fn attr_is_no_mangle(attr: &syn::Attribute) -> bool {
    if attr.path().is_ident("no_mangle") {
        return true;
    }
    (attr.path().is_ident("unsafe") || attr.path().is_ident("cfg_attr"))
        && format!("{:?}", attr.meta).contains("no_mangle")
}
