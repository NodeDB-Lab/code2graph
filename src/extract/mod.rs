// SPDX-License-Identifier: Apache-2.0

//! Extraction: one tree-sitter pass per language → neutral [`FileFacts`].
//!
//! Each [`Extractor`] parses a single source file and emits symbol definitions
//! and references in a single walk. Extractors are pure and deterministic:
//! no I/O, no storage, no resolution.
//! Cross-file linking is the resolver's job ([`crate::resolve`]).
//!
//! [`FileFacts`]: crate::graph::FileFacts

pub mod binding;
mod dispatch;
#[cfg(feature = "_extractors")]
mod support;

#[cfg(feature = "c")]
pub(crate) mod c;
#[cfg(feature = "cpp")]
pub(crate) mod cpp;
#[cfg(feature = "csharp")]
pub(crate) mod csharp;
#[cfg(feature = "dart")]
pub(crate) mod dart;
#[cfg(feature = "go")]
pub(crate) mod go;
#[cfg(feature = "hcl")]
pub(crate) mod hcl;
#[cfg(feature = "java")]
pub(crate) mod java;
#[cfg(feature = "typescript")]
pub(crate) mod javascript;
#[cfg(feature = "kotlin")]
pub(crate) mod kotlin;
#[cfg(feature = "lua")]
pub(crate) mod lua;
#[cfg(feature = "luau")]
pub(crate) mod luau;
#[cfg(feature = "pascal")]
pub(crate) mod pascal;
#[cfg(feature = "php")]
pub(crate) mod php;
#[cfg(feature = "python")]
pub(crate) mod python;
#[cfg(feature = "ruby")]
pub(crate) mod ruby;
#[cfg(feature = "rust")]
pub(crate) mod rust;
#[cfg(feature = "scala")]
pub(crate) mod scala;
#[cfg(feature = "shell")]
pub(crate) mod shell;
#[cfg(feature = "solidity")]
pub(crate) mod solidity;
#[cfg(feature = "sql")]
pub(crate) mod sql;
#[cfg(feature = "svelte")]
pub(crate) mod svelte;
#[cfg(feature = "swift")]
pub(crate) mod swift;
#[cfg(feature = "typescript")]
pub(crate) mod typescript;

pub use binding::{BindingRules, QueryBindingRule};
pub use dispatch::{
    Extractor, extract_file, extract_file_with_bindings, extract_path, extract_path_with_bindings,
};

#[cfg(feature = "c")]
pub use c::CExtractor;
#[cfg(feature = "cpp")]
pub use cpp::CppExtractor;
#[cfg(feature = "csharp")]
pub use csharp::CSharpExtractor;
#[cfg(feature = "dart")]
pub use dart::DartExtractor;
#[cfg(feature = "go")]
pub use go::GoExtractor;
#[cfg(feature = "hcl")]
pub use hcl::HclExtractor;
#[cfg(feature = "java")]
pub use java::JavaExtractor;
#[cfg(feature = "typescript")]
pub use javascript::JavaScriptExtractor;
#[cfg(feature = "kotlin")]
pub use kotlin::KotlinExtractor;
#[cfg(feature = "lua")]
pub use lua::LuaExtractor;
#[cfg(feature = "luau")]
pub use luau::LuauExtractor;
#[cfg(feature = "pascal")]
pub use pascal::PascalExtractor;
#[cfg(feature = "php")]
pub use php::PhpExtractor;
#[cfg(feature = "python")]
pub use python::PythonExtractor;
#[cfg(feature = "ruby")]
pub use ruby::RubyExtractor;
#[cfg(feature = "rust")]
pub use rust::RustExtractor;
#[cfg(feature = "scala")]
pub use scala::ScalaExtractor;
#[cfg(feature = "shell")]
pub use shell::ShellExtractor;
#[cfg(feature = "solidity")]
pub use solidity::SolidityExtractor;
#[cfg(feature = "sql")]
pub use sql::SqlExtractor;
#[cfg(feature = "sql")]
pub(crate) use sql::collect_sql_entity_references;
#[cfg(feature = "svelte")]
pub use svelte::SvelteExtractor;
#[cfg(feature = "swift")]
pub use swift::SwiftExtractor;
#[cfg(feature = "typescript")]
pub use typescript::TypeScriptExtractor;

#[cfg(all(feature = "_extractors", feature = "sql"))]
#[allow(unused_imports)]
pub(crate) use support::emit_embedded_sql_refs;
#[cfg(feature = "_extractors")]
#[allow(unused_imports)]
pub(crate) use support::{
    ExtractCtx, MIN_REF_LEN, attach_reference_scopes, byte_to_line_col, child_text,
    collect_call_references, definition_bindings, field_text, import_bindings, innermost_scope,
    is_static, make_symbol, mark_receiver_qualifier_calls, mark_self_receiver_calls,
    member_descriptors, module_name, module_symbol, node_occurrence, node_span, node_text,
    one_line_signature, push_binding, push_import_ref, push_ref, push_scope, push_type_ref,
    push_typed_binding, shift_offsets, simple_type_name, unquote,
};
