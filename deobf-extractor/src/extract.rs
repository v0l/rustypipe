use std::collections::HashSet;
use std::sync::Arc;

use itertools::Itertools;
use oxc_allocator::Vec as OxVec;
use oxc_allocator::{Allocator, Box, FromIn};
use oxc_ast::ast::{
    ArrowFunctionExpression, AssignmentExpression, AssignmentOperator, AssignmentTarget,
    BindingIdentifier, BindingPattern, Expression, ExpressionStatement, IdentifierName,
    IdentifierReference, Program, Statement, StaticMemberExpression, VariableDeclaration,
    VariableDeclarator,
};
use oxc_semantic::{NodeId, SemanticBuilder};
use oxc_span::{GetSpan, SourceType, Span, SPAN};
use oxc_str::Ident;
use regex::Regex;

use crate::visitor::{find_function, get_function_length, program_contains_string};

pub fn makeprog<'a>(statements: OxVec<'a, Statement<'a>>, allocator: &'a Allocator) -> Program<'a> {
    Program {
        span: SPAN,
        node_id: NodeId::DUMMY.into(),
        scope_id: None.into(),
        source_text: "",
        comments: OxVec::new_in(&allocator),
        hashbang: None,
        directives: OxVec::new_in(&allocator),
        body: statements,
        source_type: SourceType::script(),
    }
}

pub fn makeprog_expr<'a>(expression: Expression<'a>, allocator: &'a Allocator) -> Program<'a> {
    let statements = OxVec::from_array_in(
        [Statement::ExpressionStatement(Box::new_in(
            ExpressionStatement {
                span: SPAN,
                node_id: NodeId::DUMMY.into(),
                expression,
            },
            allocator,
        ))],
        allocator,
    );
    makeprog(statements, allocator)
}

fn make_stub_fn<'a>(value: Option<Expression<'a>>, allocator: &'a Allocator) -> Expression<'a> {
    Expression::ArrowFunctionExpression(Box::new_in(
        ArrowFunctionExpression {
            node_id: NodeId::DUMMY.into(),
            span: SPAN,
            expression: value.is_some(),
            r#async: false,
            type_parameters: None,
            params: Box::new_in(
                oxc_ast::ast::FormalParameters {
                    node_id: NodeId::DUMMY.into(),
                    span: SPAN,
                    kind: oxc_ast::ast::FormalParameterKind::ArrowFormalParameters,
                    items: OxVec::new_in(allocator),
                    rest: None,
                },
                allocator,
            ),
            return_type: None,
            body: Box::new_in(
                oxc_ast::ast::FunctionBody {
                    node_id: NodeId::DUMMY.into(),
                    span: SPAN,
                    directives: OxVec::new_in(allocator),
                    statements: match value {
                        Some(value) => OxVec::from_array_in(
                            [Statement::ExpressionStatement(Box::new_in(
                                ExpressionStatement {
                                    node_id: NodeId::DUMMY.into(),
                                    span: SPAN,
                                    expression: value,
                                },
                                allocator,
                            ))],
                            allocator,
                        ),
                        None => OxVec::new_in(allocator),
                    },
                },
                allocator,
            ),
            scope_id: None.into(),
            pure: false,
            pife: false,
        },
        allocator,
    ))
}

fn prog_to_expr<'a>(program: Program<'a>) -> Expression<'a> {
    let s1 = program.body.into_iter().next().unwrap();
    if let Statement::ExpressionStatement(expr) = s1 {
        expr.unbox().expression
    } else {
        panic!("invalid statement");
    }
}

fn make_declaration<'a>(
    fname: String,
    g: bool,
    value: Expression<'a>,
    allocator: &'a Allocator,
) -> Statement<'a> {
    if g {
        Statement::ExpressionStatement(Box::new_in(
            ExpressionStatement {
                node_id: NodeId::DUMMY.into(),
                span: SPAN,
                expression: Expression::AssignmentExpression(Box::new_in(
                    AssignmentExpression {
                        node_id: NodeId::DUMMY.into(),
                        span: SPAN,
                        operator: AssignmentOperator::Assign,
                        left: AssignmentTarget::StaticMemberExpression(Box::new_in(
                            StaticMemberExpression {
                                node_id: NodeId::DUMMY.into(),
                                span: SPAN,
                                object: Expression::Identifier(Box::new_in(
                                    IdentifierReference {
                                        node_id: NodeId::DUMMY.into(),
                                        span: SPAN,
                                        name: Ident::from_in("g", &allocator),
                                        reference_id: None.into(),
                                    },
                                    &allocator,
                                )),
                                property: IdentifierName {
                                    node_id: NodeId::DUMMY.into(),
                                    span: SPAN,
                                    name: Ident::from_in(fname, &allocator),
                                },
                                optional: false,
                            },
                            &allocator,
                        )),
                        right: value,
                    },
                    &allocator,
                )),
            },
            &allocator,
        ))
    } else {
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
                                name: Ident::from_in(fname, &allocator),
                                symbol_id: None.into(),
                            },
                            &allocator,
                        )),
                        type_annotation: None,
                        init: Some(value),
                        definite: false,
                    }],
                    &allocator,
                ),
                declare: false,
            },
            &allocator,
        ))
    }
}

// overrides
// g.hB.prototype.X=
// g.hB[F[65]][F[22]]=function

pub fn extract_function<'a>(
    program: &mut Program<'a>,
    name: String,
    visited: &mut HashSet<String>,
    extracted: &mut Vec<(Statement<'a>, Span)>,
    source_text: Arc<String>,
    allocator: &'a Allocator,
) {
    let mut found_func = None;

    if visited.contains(&name) {
        return;
    }
    log::debug!("deobf: extracting function {name}");

    let (fname, g) = match name.strip_prefix("g.") {
        Some(n) => (n.to_owned(), true),
        None => (name.to_owned(), false),
    };

    let found = match find_function(program, fname.to_owned(), g, allocator) {
        Some(f) => f,
        None => {
            log::error!("function {name} not found");
            return;
        }
    };
    let fprog = makeprog_expr(found, allocator);
    let flen = get_function_length(&fprog);

    if flen < 3 {
        match program_contains_string(&fprog, &["yt.logging.", "Trusted Stream URL"]) {
            Some(0) => {
                log::debug!("stubbing logging func {name}; len={flen}");
                found_func = Some(make_stub_fn(None, &allocator));
            }
            Some(1) => {
                log::debug!("stubbing url verification func {name}; len={flen}");
                found_func = Some(make_stub_fn(
                    Some(Expression::BooleanLiteral(Box::new_in(
                        oxc_ast::ast::BooleanLiteral {
                            node_id: NodeId::DUMMY.into(),
                            span: SPAN,
                            value: true,
                        },
                        &allocator,
                    ))),
                    &allocator,
                ));
            }
            _ => {}
        }
    }

    let semantic = SemanticBuilder::new().build(&fprog);
    if !semantic.errors.is_empty() {
        let reason = semantic
            .errors
            .into_iter()
            .map(|error| format!("{:?}", error.with_source_code(Arc::clone(&source_text))))
            .join("\n");
        log::error!("could not evaluate function {name}:\n{reason}");
        return;
    }

    visited.insert(name);

    let found_func = match found_func {
        Some(f) => f,
        None => {
            let symbol_table = semantic.semantic.scoping();

            // extract dependencies
            for (name, reference_id_list) in symbol_table.root_unresolved_references() {
                if name == "g" {
                    let re_var = Regex::new(r"g\.[\w$]{1,3}\b").unwrap();
                    for reference_id in reference_id_list {
                        let reference = symbol_table.get_reference(*reference_id);
                        let node = semantic.semantic.nodes().get_node(reference.node_id());
                        let found = re_var
                            .captures_at(&source_text, node.span().start as usize)
                            .unwrap();
                        let g_name = found[0].to_string();
                        // println!("todo: {g_name}");
                        extract_function(
                            program,
                            g_name,
                            visited,
                            extracted,
                            source_text.clone(),
                            allocator,
                        );
                    }
                } else if !javascript_globals::GLOBALS_BUILTIN.contains_key(name)
                    && !javascript_globals::GLOBALS_BROWSER.contains_key(name)
                    && name != "arguments"
                {
                    extract_function(
                        program,
                        name.to_string(),
                        visited,
                        extracted,
                        source_text.clone(),
                        allocator,
                    );
                }
            }

            prog_to_expr(fprog)
        }
    };

    let loc = found_func.span();
    let st = make_declaration(fname, g, found_func, allocator);
    extracted.push((st, loc));
}
