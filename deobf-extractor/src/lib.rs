mod error;
mod extract;
mod visitor;

use std::collections::HashSet;
use std::sync::Arc;

use itertools::Itertools;
use oxc_allocator::Vec as OxVec;
use oxc_allocator::{Allocator, Box, FromIn};
use oxc_ast::ast::{
    BindingIdentifier, BindingPattern, Expression, ObjectExpression, Statement,
    VariableDeclaration, VariableDeclarator,
};
use oxc_parser::Parser;
use oxc_semantic::NodeId;
use oxc_span::{SourceType, SPAN};
use oxc_str::Ident;

use extract::{extract_function, makeprog};
use visitor::{find_deobf_fn, get_script_body};

pub use crate::error::DeobfExtractionError;

pub const DEOBF_SIG_FUNC_NAME: &str = "deobf_sig";
pub const DEOBF_NSIG_FUNC_NAME: &str = "deobf_nsig";

pub fn extract_deobf_fn(player_js: Arc<String>) -> Result<String, DeobfExtractionError> {
    let allocator = Allocator::new();
    let ret = Parser::new(&allocator, &player_js, SourceType::script()).parse();
    if !ret.errors.is_empty() {
        let msg = ret
            .errors
            .into_iter()
            .map(|e| e.with_source_code(player_js.clone()))
            .join("\n");
        return Err(DeobfExtractionError::Parsing(msg));
    }

    let mut program = ret.program;
    let script_body = get_script_body(&mut program, &allocator)
        .and_then(|fx| fx.body)
        .ok_or(DeobfExtractionError::NotFound("script body"))?;
    let mut program = makeprog(script_body.unbox().statements, &allocator);

    let start_fn =
        find_deobf_fn(&program).ok_or(DeobfExtractionError::NotFound("deobf function"))?;

    let mut visited = HashSet::new();
    let mut extracted = vec![(
        Statement::VariableDeclaration(Box::new_in(
            VariableDeclaration {
                node_id: NodeId::DUMMY.into(),
                span: SPAN,
                kind: oxc_ast::ast::VariableDeclarationKind::Const,
                declarations: OxVec::from_array_in(
                    [VariableDeclarator {
                        node_id: NodeId::DUMMY.into(),
                        span: SPAN,
                        kind: oxc_ast::ast::VariableDeclarationKind::Const,
                        id: BindingPattern::BindingIdentifier(Box::new_in(
                            BindingIdentifier {
                                node_id: NodeId::DUMMY.into(),
                                span: SPAN,
                                name: Ident::from_in("g", &allocator),
                                symbol_id: None.into(),
                            },
                            &allocator,
                        )),
                        type_annotation: None,
                        init: Some(Expression::ObjectExpression(Box::new_in(
                            ObjectExpression {
                                node_id: NodeId::DUMMY.into(),
                                span: SPAN,
                                properties: OxVec::new_in(&allocator),
                            },
                            &allocator,
                        ))),
                        definite: false,
                    }],
                    &allocator,
                ),
                declare: false,
            },
            &allocator,
        )),
        SPAN,
    )];
    extract_function(
        &mut program,
        start_fn.to_owned(),
        &mut visited,
        &mut extracted,
        player_js.clone(),
        &allocator,
    );

    if extracted.len() < 2 {
        return Err(DeobfExtractionError::NotFound("nothing extracted"));
    }

    extracted.sort_by_key(|(_, pos)| pos.start);
    let extracted_statements =
        OxVec::from_iter_in(extracted.into_iter().map(|(s, _)| s), &allocator);

    let extracted_script = makeprog(extracted_statements, &allocator);

    let printed = oxc_codegen::Codegen::new()
        .with_options(oxc_codegen::CodegenOptions {
            minify: true,
            ..Default::default()
        })
        .build(&extracted_script);
    let script = printed.code
        + "\nconst solver=({sig,n})=>{const url="
        + &start_fn
        + r#"("https://youtube.com/watch?v=yt-dlp-wins","s",sig?encodeURIComponent(sig):undefined,);url.set("n",n);const proto=Object.getPrototypeOf(url);const keys=Object.keys(proto).concat(Object.getOwnPropertyNames(proto));for(const key of keys){if(!["constructor","set","get","clone"].includes(key)){url[key]();break}}const s=url.get("s");return{sig:s?decodeURIComponent(s):null,n:url.get("n")??null}};function deobf_sig(sig) {return solver({sig}).sig} function deobf_nsig(n) {return solver({n}).n}"#;

    Ok(script)
}
