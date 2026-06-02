use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

use itertools::Itertools;
use oxc_allocator::{Allocator, Box as OxBox, FromIn, Vec as OxVec};
use oxc_ast::ast::{
    ArrowFunctionExpression, AssignmentExpression, AssignmentOperator, AssignmentTarget,
    BindingIdentifier, BindingPattern, Expression, ExpressionStatement, IdentifierName,
    IdentifierReference, Program, Statement, StaticMemberExpression, VariableDeclaration,
    VariableDeclarator,
};
use oxc_semantic::{NodeId, SemanticBuilder};
use oxc_span::{GetSpan, SourceType, SPAN};
use oxc_str::Ident;
use regex::Regex;

use crate::visitor::{find_function, get_function_length, program_contains_string};

pub fn makeprog<'a>(statements: OxVec<'a, Statement<'a>>, allocator: &'a Allocator) -> Program<'a> {
    Program {
        span: SPAN,
        node_id: NodeId::DUMMY.into(),
        scope_id: None.into(),
        source_text: "",
        comments: OxVec::new_in(allocator),
        hashbang: None,
        directives: OxVec::new_in(allocator),
        body: statements,
        source_type: SourceType::script(),
    }
}

pub fn makeprog_expr<'a>(expression: Expression<'a>, allocator: &'a Allocator) -> Program<'a> {
    let statements = OxVec::from_array_in(
        [Statement::ExpressionStatement(OxBox::new_in(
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

pub fn makeprog_stmt<'a>(statement: Statement<'a>, allocator: &'a Allocator) -> Program<'a> {
    let statements = OxVec::from_array_in([statement], allocator);
    makeprog(statements, allocator)
}

fn make_stub_fn<'a>(value: Option<Expression<'a>>, allocator: &'a Allocator) -> Expression<'a> {
    Expression::ArrowFunctionExpression(OxBox::new_in(
        ArrowFunctionExpression {
            node_id: NodeId::DUMMY.into(),
            span: SPAN,
            expression: value.is_some(),
            r#async: false,
            type_parameters: None,
            params: OxBox::new_in(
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
            body: OxBox::new_in(
                oxc_ast::ast::FunctionBody {
                    node_id: NodeId::DUMMY.into(),
                    span: SPAN,
                    directives: OxVec::new_in(allocator),
                    statements: match value {
                        Some(value) => OxVec::from_array_in(
                            [Statement::ExpressionStatement(OxBox::new_in(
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

fn prog_to_stmt<'a>(program: Program<'a>) -> Statement<'a> {
    program.body.into_iter().next().unwrap()
}

fn make_declaration<'a>(
    fname: String,
    g: bool,
    value: Expression<'a>,
    allocator: &'a Allocator,
) -> Statement<'a> {
    let span = value.span();
    if g {
        Statement::ExpressionStatement(OxBox::new_in(
            ExpressionStatement {
                node_id: NodeId::DUMMY.into(),
                span,
                expression: Expression::AssignmentExpression(OxBox::new_in(
                    AssignmentExpression {
                        node_id: NodeId::DUMMY.into(),
                        span: SPAN,
                        operator: AssignmentOperator::Assign,
                        left: AssignmentTarget::StaticMemberExpression(OxBox::new_in(
                            StaticMemberExpression {
                                node_id: NodeId::DUMMY.into(),
                                span: SPAN,
                                object: Expression::Identifier(OxBox::new_in(
                                    IdentifierReference {
                                        node_id: NodeId::DUMMY.into(),
                                        span: SPAN,
                                        name: Ident::from_in("g", allocator),
                                        reference_id: None.into(),
                                    },
                                    allocator,
                                )),
                                property: IdentifierName {
                                    node_id: NodeId::DUMMY.into(),
                                    span: SPAN,
                                    name: Ident::from_in(fname, allocator),
                                },
                                optional: false,
                            },
                            allocator,
                        )),
                        right: value,
                    },
                    allocator,
                )),
            },
            allocator,
        ))
    } else {
        Statement::VariableDeclaration(OxBox::new_in(
            VariableDeclaration {
                node_id: NodeId::DUMMY.into(),
                span,
                kind: oxc_ast::ast::VariableDeclarationKind::Const,
                declarations: OxVec::from_array_in(
                    [VariableDeclarator {
                        node_id: NodeId::DUMMY.into(),
                        span: SPAN,
                        kind: oxc_ast::ast::VariableDeclarationKind::Const,
                        id: BindingPattern::BindingIdentifier(OxBox::new_in(
                            BindingIdentifier {
                                node_id: NodeId::DUMMY.into(),
                                span: SPAN,
                                name: Ident::from_in(fname, allocator),
                                symbol_id: None.into(),
                            },
                            allocator,
                        )),
                        type_annotation: None,
                        init: Some(value),
                        definite: false,
                    }],
                    allocator,
                ),
                declare: false,
            },
            allocator,
        ))
    }
}

fn extract_function_deps<'a>(
    program: &mut Program<'a>,
    name: &str,
    fprog: &Program<'a>,
    visited: &mut HashSet<String>,
    extracted: &mut OxVec<'a, Statement<'a>>,
    source_text: Arc<String>,
    allocator: &'a Allocator,
) {
    let semantic = SemanticBuilder::new().build(fprog);
    if !semantic.errors.is_empty() {
        let reason = semantic
            .errors
            .into_iter()
            .map(|error| format!("{:?}", error.with_source_code(Arc::clone(&source_text))))
            .join("\n");
        log::error!("could not evaluate function {name}:\n{reason}");
        return;
    }

    let symbol_table = semantic.semantic.scoping();

    // extract dependencies
    static RE_VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^g\.[\w$]+").unwrap());
    for (name, reference_id_list) in symbol_table.root_unresolved_references() {
        if name == "g" {
            for reference_id in reference_id_list {
                let reference = symbol_table.get_reference(*reference_id);
                let node = semantic.semantic.nodes().get_node(reference.node_id());
                let pos = node.span().start as usize;
                let found = RE_VAR.captures(&source_text[pos..]).unwrap();
                let g_name = &found[0];
                extract_function(
                    program,
                    g_name,
                    visited,
                    extracted,
                    source_text.clone(),
                    allocator,
                );
            }
        } else if !(name.len() > 2
            && (javascript_globals::GLOBALS_BUILTIN.contains_key(name)
                || javascript_globals::GLOBALS_BROWSER.contains_key(name)))
            && name != "arguments"
        {
            extract_function(
                program,
                name.as_str(),
                visited,
                extracted,
                source_text.clone(),
                allocator,
            );
        }
    }
}

pub fn extract_function<'a>(
    program: &mut Program<'a>,
    name: &str,
    visited: &mut HashSet<String>,
    extracted: &mut OxVec<'a, Statement<'a>>,
    source_text: Arc<String>,
    allocator: &'a Allocator,
) {
    let mut found_func = None;

    if visited.contains(name) {
        return;
    }
    visited.insert(name.to_owned());
    log::debug!("deobf: extracting function {name}");

    let (fname, g) = match name.strip_prefix("g.") {
        Some(n) => (n.to_owned(), true),
        None => (name.to_owned(), false),
    };

    let (found, overloads) =
        match find_function(program, fname.to_owned(), g, source_text.clone(), allocator) {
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
                found_func = Some(make_stub_fn(None, allocator));
            }
            Some(1) => {
                log::debug!("stubbing url verification func {name}; len={flen}");
                found_func = Some(make_stub_fn(
                    Some(Expression::BooleanLiteral(OxBox::new_in(
                        oxc_ast::ast::BooleanLiteral {
                            node_id: NodeId::DUMMY.into(),
                            span: SPAN,
                            value: true,
                        },
                        allocator,
                    ))),
                    allocator,
                ));
            }
            _ => {}
        }
    }

    let found_func = match found_func {
        Some(f) => f,
        None => {
            extract_function_deps(
                program,
                name,
                &fprog,
                visited,
                extracted,
                source_text.clone(),
                allocator,
            );
            prog_to_expr(fprog)
        }
    };

    extracted.push(make_declaration(fname, g, found_func, allocator));
    // extracted.extend(overloads);

    for (stmt, name) in overloads {
        let olprog = makeprog_stmt(stmt, allocator);
        extract_function_deps(
            program,
            &name,
            &olprog,
            visited,
            extracted,
            source_text.clone(),
            allocator,
        );
        extracted.push(prog_to_stmt(olprog));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use oxc_parser::Parser;

    #[test]
    fn t_extract_function() {
        let dyn_assign_js = Arc::new(
            r#"g.hB=function(){return "Hello"};g.hB[F[65]][F[42]]=function(){return "set"};"#
                .to_owned(),
        );

        let allocator = Allocator::new();
        let ret = Parser::new(&allocator, &dyn_assign_js, SourceType::script()).parse();
        assert!(ret.errors.is_empty());

        let mut program = ret.program;

        let (found_fn, overloads) = find_function(
            &mut program,
            "hB".to_owned(),
            true,
            dyn_assign_js.clone(),
            &allocator,
        )
        .unwrap();
        assert!(found_fn.is_function());
        assert_eq!(overloads.len(), 1);
    }

    #[test]
    fn t_extract_function2() {
        let dyn_assign_js = Arc::new(
            r#"g.hB=function(){return "Hello"};g.hB.prototype.set=function(){return "set"};"#
                .to_owned(),
        );

        let allocator = Allocator::new();
        let ret = Parser::new(&allocator, &dyn_assign_js, SourceType::script()).parse();
        assert!(ret.errors.is_empty());

        let mut program = ret.program;

        let (found_fn, overloads) = find_function(
            &mut program,
            "hB".to_owned(),
            true,
            dyn_assign_js.clone(),
            &allocator,
        )
        .unwrap();
        assert!(found_fn.is_function());
        assert_eq!(overloads.len(), 1);
    }

    #[test]
    fn t_extract_function3() {
        let dyn_assign_js = Arc::new(r#"g.hB=function(){return "Hello"}"#.to_owned());

        let allocator = Allocator::new();
        let ret = Parser::new(&allocator, &dyn_assign_js, SourceType::script()).parse();
        assert!(ret.errors.is_empty());

        let mut program = ret.program;

        let (found_fn, overloads) = find_function(
            &mut program,
            "hB".to_owned(),
            true,
            dyn_assign_js.clone(),
            &allocator,
        )
        .unwrap();
        assert!(found_fn.is_function());
        assert_eq!(overloads.len(), 1);
    }
}
