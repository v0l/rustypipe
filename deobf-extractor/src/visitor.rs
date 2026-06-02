use std::sync::Arc;

use oxc_allocator::{Allocator, Box as OxBox, TakeIn};
use oxc_ast::ast::{
    AssignmentExpression, AssignmentOperator, AssignmentTarget, BindingPattern, Expression,
    Function, FunctionBody, Program, Statement, StringLiteral, UnaryOperator, VariableDeclarator,
};
use oxc_ast_visit::{Visit, VisitMut};
use oxc_semantic::NodeId;
use oxc_span::GetSpan;

pub fn get_script_body<'a>(
    program: &mut Program<'a>,
    allocator: &'a Allocator,
) -> Option<Function<'a>> {
    let mut ff = BodyFinder {
        allocator,
        found_function: None,
    };
    ff.visit_program(program);
    ff.found_function
}

struct BodyFinder<'a> {
    allocator: &'a Allocator,
    found_function: Option<Function<'a>>,
}

impl<'a> VisitMut<'a> for BodyFinder<'a> {
    fn visit_function(&mut self, func: &mut Function<'a>, _flags: oxc_semantic::ScopeFlags) {
        if self.found_function.is_none() && func.body.is_some() {
            let params = &func.params.items;
            let has_single_g = params.len() == 1
                && matches!(
                    &params[0].pattern,
                    BindingPattern::BindingIdentifier(id)
                        if id.name == "g"
                );
            if has_single_g {
                self.found_function = Some(func.take_in(self.allocator));
            }
        }
    }
}

pub fn find_function<'a>(
    program: &mut Program<'a>,
    name: String,
    g: bool,
    source_text: Arc<String>,
    allocator: &'a Allocator,
) -> Option<(Expression<'a>, Vec<(Statement<'a>, String)>)> {
    let mut ff = FunctionFinder {
        allocator,
        name,
        g,
        source_text,
        found: None,
        overloads: Vec::new(),
    };
    ff.visit_program(program);
    ff.found.map(|f| (f, ff.overloads))
}

struct FunctionFinder<'a> {
    allocator: &'a Allocator,
    name: String,
    g: bool,
    source_text: Arc<String>,
    found: Option<Expression<'a>>,
    overloads: Vec<(Statement<'a>, String)>,
}

impl<'a> FunctionFinder<'a> {
    fn assignment_target_matches(&self, at: &AssignmentTarget<'a>, i: usize) -> usize {
        match at {
            // x = fn
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.id_matches(id.name.as_str(), i)
            }
            // g.hB = fn
            AssignmentTarget::StaticMemberExpression(static_member_expression) => {
                // First level must be g.
                if let Expression::Identifier(oid) = &static_member_expression.object {
                    if self.g
                        && oid.name == "g"
                        && static_member_expression.property.name.as_str() == self.name
                    {
                        return i + 1;
                    }
                }
                self.expression_matches(&static_member_expression.object, i)
            }
            // g.hB[F[65]][F[22]] = fn
            //  CME{object: CME{object: SME{object: g, property: hB}, expression: CME{object: F, expression: 65}}, expression: CME{object: F, expression: 22}}
            // hB[F[65]][F[22]] = fn
            //  CME{object: CME{object:hB, expression: CME{object: F, expression: 65}}, expression: CME{object: F, expression: 22}}
            AssignmentTarget::ComputedMemberExpression(id) => {
                self.expression_matches(&id.object, i + 1)
            }
            _ => 0,
        }
    }

    fn expression_matches(&self, exp: &Expression<'a>, i: usize) -> usize {
        match exp {
            Expression::ComputedMemberExpression(computed_member_expression) => {
                self.expression_matches(&computed_member_expression.object, i + 1)
            }
            Expression::StaticMemberExpression(static_member_expression) => {
                if let Expression::Identifier(oid) = &static_member_expression.object {
                    if self.g
                        && oid.name == "g"
                        && static_member_expression.property.name.as_str() == self.name
                    {
                        return i + 1;
                    }
                }
                self.expression_matches(&static_member_expression.object, i + 1)
            }
            Expression::Identifier(id) => self.id_matches(id.name.as_str(), i),
            _ => 0,
        }
    }

    fn id_matches(&self, id: &str, i: usize) -> usize {
        if !self.g && id == self.name {
            i + 1
        } else {
            0
        }
    }
}

impl<'a> VisitMut<'a> for FunctionFinder<'a> {
    fn visit_assignment_expression(&mut self, it: &mut AssignmentExpression<'a>) {
        let depth = self.assignment_target_matches(&it.left, 0);
        if depth == 1 {
            if self.found.is_none() {
                self.found = Some(it.right.take_in(self.allocator));
            }
        } else if depth > 1 {
            let stmt = Statement::ExpressionStatement(OxBox::new_in(
                oxc_ast::ast::ExpressionStatement {
                    span: it.span,
                    node_id: NodeId::DUMMY.into(),
                    expression: Expression::AssignmentExpression(it.take_in_box(self.allocator)),
                },
                self.allocator,
            ));

            self.overloads.push((
                stmt,
                it.left.span().source_text(&self.source_text).to_owned(),
            ));
        }
    }

    fn visit_variable_declarator(&mut self, it: &mut VariableDeclarator<'a>) {
        if !self.g && self.found.is_none() {
            if let BindingPattern::BindingIdentifier(ident) = &it.id {
                if ident.name.as_str() == self.name {
                    if let Some(init) = &mut it.init {
                        self.found = Some(init.take_in(self.allocator));
                    }
                }
            }
        }
    }
}

pub fn program_contains_string(program: &Program<'_>, strings: &[&str]) -> Option<u32> {
    let mut sf = StringFinder {
        strings,
        found: None,
    };
    sf.visit_program(program);
    sf.found
}

struct StringFinder<'a> {
    strings: &'a [&'a str],
    found: Option<u32>,
}

impl<'a> Visit<'a> for StringFinder<'a> {
    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if self.found.is_none() {
            self.found = self
                .strings
                .iter()
                .position(|s| it.value.starts_with(s))
                .map(|x| x as u32);
        }
    }
}

pub fn get_function_length(program: &Program<'_>) -> usize {
    let mut fl = FunctionLength { len: 0 };
    fl.visit_program(program);
    fl.len
}

struct FunctionLength {
    len: usize,
}

impl<'a> Visit<'a> for FunctionLength {
    fn visit_function_body(&mut self, it: &FunctionBody<'a>) {
        self.len += it.statements.len();
    }
}

pub fn find_deobf_fn<'a>(program: &Program<'a>) -> Option<String> {
    let mut df = DeobfFinder { found: None };
    df.visit_program(program);
    df.found
}

struct DeobfFinder {
    found: Option<String>,
}

impl DeobfFinder {
    /// p0 = new g.Hd(p0, !0);
    fn is_url_creation(stmt: &Statement<'_>, p0: &str) -> bool {
        if let Statement::ExpressionStatement(expr) = stmt {
            if let Expression::AssignmentExpression(ae) = &expr.expression {
                if ae.operator == AssignmentOperator::Assign
                    && ae.left.get_identifier_name().is_some_and(|n| n == p0)
                {
                    if let Expression::NewExpression(ne) = &ae.right {
                        if let Expression::StaticMemberExpression(gne) = &ne.callee {
                            if gne
                                .object
                                .get_identifier_reference()
                                .is_some_and(|r| r.name == "g")
                                && ne.arguments.len() == 2
                            {
                                let a0 = &ne.arguments[0];
                                let a1 = &ne.arguments[1];

                                if a0.as_expression().is_some_and(|x| x.is_specific_id(p0)) {
                                    if let Some(Expression::UnaryExpression(ue)) =
                                        a1.as_expression()
                                    {
                                        if ue.operator == UnaryOperator::LogicalNot
                                            && ue.argument.is_number_0()
                                        {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// p0.set("alr", "yes");
    fn is_set_alr_yes(stmt: &Statement<'_>, p0: &str) -> bool {
        if let Statement::ExpressionStatement(expr) = stmt {
            if let Expression::CallExpression(call) = &expr.expression {
                if let Some(callee) = call.callee.as_member_expression() {
                    if callee.object().is_specific_id(p0) {
                        if callee.static_property_name().is_some_and(|pn| pn != "set") {
                            return false;
                        }
                        if call.arguments.len() == 2 {
                            if let (Some(a0), Some(a1)) = (
                                call.arguments[0].as_expression(),
                                call.arguments[1].as_expression(),
                            ) {
                                // accept string literal "alr" or any expression in case this gets obfuscated
                                if a0.is_string_literal() && !a0.is_specific_string_literal("alr") {
                                    return false;
                                }
                                if a1.is_string_literal() && !a1.is_specific_string_literal("yes") {
                                    return false;
                                }
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    fn is_deobf_function(expression: &Expression<'_>) -> bool {
        let res = match expression {
            Expression::FunctionExpression(f) => {
                if f.r#async {
                    None
                } else {
                    f.body.as_ref().map(|b| (b, f.params.items.first()))
                }
            }
            Expression::ArrowFunctionExpression(f) => {
                if f.r#async {
                    None
                } else {
                    Some((&f.body, f.params.items.first()))
                }
            }
            _ => None,
        };

        res.is_some_and(|(body, p0)| {
            if let Some(p0) = p0 {
                if let BindingPattern::BindingIdentifier(p0_id) = &p0.pattern {
                    let p0n = p0_id.name.as_str();
                    if !(4..11).contains(&body.statements.len()) {
                        return false;
                    }
                    if let Some(i_url_creation) = body
                        .statements
                        .iter()
                        .position(|s| Self::is_url_creation(s, p0n))
                    {
                        return body
                            .statements
                            .iter()
                            .skip(i_url_creation + 1)
                            .any(|s| Self::is_set_alr_yes(s, p0n));
                    }
                }
            }
            false
        })
    }
}

impl<'a> Visit<'a> for DeobfFinder {
    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if self.found.is_none()
            && matches!(
                &it.left,
                AssignmentTarget::AssignmentTargetIdentifier(_)
                    | AssignmentTarget::StaticMemberExpression(_)
            )
            && Self::is_deobf_function(&it.right)
        {
            match &it.left {
                AssignmentTarget::AssignmentTargetIdentifier(id) => {
                    self.found = Some(id.name.to_string());
                }
                AssignmentTarget::StaticMemberExpression(id) => {
                    if let Some(idr) = id.object.get_identifier_reference() {
                        self.found = Some(format!("{}.{}", idr.name, id.property.name))
                    }
                }
                _ => {}
            }
        }
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if self.found.is_none() {
            if let Some(init) = &it.init {
                if Self::is_deobf_function(init) {
                    if let Some(ident) = it.id.get_identifier_name() {
                        self.found = Some(ident.to_string());
                    }
                }
            }
        }
    }
}
