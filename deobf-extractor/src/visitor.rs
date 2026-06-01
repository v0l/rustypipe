use oxc_allocator::{Allocator, TakeIn};
use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, VisitMut};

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
                return;
            }
        }
    }
}

pub fn find_function<'a>(
    program: &mut Program<'a>,
    name: String,
    g: bool,
    allocator: &'a Allocator,
) -> Option<Expression<'a>> {
    let mut ff = FunctionFinder {
        allocator,
        name,
        g,
        found: None,
    };
    ff.visit_program(program);
    ff.found
}

struct FunctionFinder<'a> {
    allocator: &'a Allocator,
    name: String,
    g: bool,
    found: Option<Expression<'a>>,
}

impl<'a> FunctionFinder<'a> {
    fn assignment_matches(&self, it: &mut AssignmentExpression<'a>) -> bool {
        if matches!(it.operator, AssignmentOperator::Assign) {
            if self.g {
                if let AssignmentTarget::StaticMemberExpression(id) = &it.left {
                    if let Expression::Identifier(oid) = &id.object {
                        if oid.name == "g" && id.property.name.as_str() == &self.name {
                            return true;
                        }
                    }
                }
            } else {
                if let AssignmentTarget::AssignmentTargetIdentifier(id) = &it.left {
                    if id.name.as_str() == &self.name {
                        return true;
                    }
                }
            }
        }
        false
    }
}

impl<'a> VisitMut<'a> for FunctionFinder<'a> {
    fn visit_assignment_expression(&mut self, it: &mut AssignmentExpression<'a>) {
        if self.found.is_none() && self.assignment_matches(it) {
            // let mut dummy_ex = dummy_ex(&self.allocator);
            // std::mem::swap(&mut it.right, &mut dummy_ex);
            // self.found = Some(dummy_ex);
            self.found = Some(it.right.take_in(self.allocator));
        }
    }

    fn visit_variable_declarator(&mut self, it: &mut VariableDeclarator<'a>) {
        if self.found.is_none() && !self.g {
            if let BindingPattern::BindingIdentifier(ident) = &it.id {
                if ident.name.as_str() == &self.name {
                    if let Some(init) = &mut it.init {
                        self.found = Some(init.take_in(self.allocator));
                        // let mut dummy_ex = dummy_ex(&self.allocator);
                        // std::mem::swap(init, &mut dummy_ex);
                        // self.found = Some(dummy_ex);
                        return;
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
                            {
                                if ne.arguments.len() == 2 {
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
                    f.body.as_ref().map(|b| (b, f.params.items.get(0)))
                }
            }
            Expression::ArrowFunctionExpression(f) => {
                if f.r#async {
                    None
                } else {
                    Some((&f.body, f.params.items.get(0)))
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
