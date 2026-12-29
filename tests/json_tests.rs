use nftables::expr::{self, BinaryOperation, Expression, Meta, MetaKey, NamedExpression};
use nftables::stmt::{self, Counter, Match, Operator, Queue, Statement};
use nftables::{schema::*, types::*};
use serde_json::json;
use std::borrow::Cow;
use std::collections::BTreeMap;

#[test]
fn test_chain_table_rule_inet() {
    // Equivalent nft command:
    // ```
    // nft "add table inet some_inet_table;
    //  add chain inet some_inet_table some_inet_chain
    //    '{ type filter hook forward priority 0; policy accept; }'"
    // ```
    let expected: Nftables = Nftables {
        objects: Cow::Borrowed(&[
            NfObject::CmdObject(NfCmd::Add(NfListObject::Table(Table {
                family: NfFamily::INet,
                name: Cow::Borrowed("some_inet_table"),
                handle: None,
            }))),
            NfObject::CmdObject(NfCmd::Add(NfListObject::Chain(Chain {
                family: NfFamily::INet,
                table: Cow::Borrowed("some_inet_table"),
                name: Cow::Borrowed("some_inet_chain"),
                newname: None,
                handle: None,
                _type: Some(NfChainType::Filter),
                hook: Some(NfHook::Forward),
                prio: None,
                dev: None,
                policy: Some(NfChainPolicy::Accept),
            }))),
        ]),
    };
    let json = json!({"nftables":[
        {"add":{"table":{"family":"inet","name":"some_inet_table"}}},
        {"add":{"chain":{"family":"inet","table":"some_inet_table",
            "name":"some_inet_chain","type":"filter","hook":"forward","policy":"accept"}}}
    ]});
    println!("{json}");
    let parsed: Nftables = serde_json::from_value(json).unwrap();
    assert_eq!(expected, parsed);
}

#[test]
/// Test JSON serialization of flow and flowtable.
fn test_flowtable() {
    // equivalent nft command:
    // ```
    // nft 'flush ruleset; add table inet some_inet_table;
    //   add chain inet some_inet_table forward;
    //  add flowtable inet some_inet_table flowed { hook ingress priority filter; devices = { lo }; };
    //  add rule inet some_inet_table forward ct state established flow add @flowed'
    // ```
    let expected: Nftables = Nftables {
        objects: Cow::Borrowed(&[
            NfObject::ListObject(NfListObject::Table(Table {
                family: NfFamily::INet,
                name: Cow::Borrowed("some_inet_table"),
                handle: None,
            })),
            NfObject::ListObject(NfListObject::FlowTable(FlowTable {
                family: NfFamily::INet,
                table: Cow::Borrowed("some_inet_table"),
                name: Cow::Borrowed("flowed"),
                handle: None,
                hook: Some(NfHook::Ingress),
                prio: Some(0),
                dev: Some(Cow::Borrowed(&[Cow::Borrowed("lo")])),
            })),
            NfObject::ListObject(NfListObject::Chain(Chain {
                family: NfFamily::INet,
                table: Cow::Borrowed("some_inet_table"),
                name: Cow::Borrowed("some_inet_chain"),
                newname: None,
                handle: None,
                _type: Some(NfChainType::Filter),
                hook: Some(NfHook::Forward),
                prio: None,
                dev: None,
                policy: Some(NfChainPolicy::Accept),
            })),
            NfObject::ListObject(NfListObject::Rule(Rule {
                family: NfFamily::INet,
                table: Cow::Borrowed("some_inet_table"),
                chain: Cow::Borrowed("some_inet_chain"),
                expr: Cow::Borrowed(&[
                    Statement::Flow(stmt::Flow {
                        op: stmt::SetOp::Add,
                        flowtable: Cow::Borrowed("@flowed"),
                    }),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::CT(expr::CT {
                            key: Cow::Borrowed("state"),
                            family: None,
                            dir: None,
                        })),
                        op: Operator::IN,
                        right: Expression::String(Cow::Borrowed("established")),
                    }),
                ]),
                handle: None,
                index: None,
                comment: None,
            })),
        ]),
    };
    let json = json!({"nftables":[
        {"table":{"family":"inet","name":"some_inet_table"}},
        {"flowtable":{"family":"inet","table":"some_inet_table","name":"flowed",
            "hook":"ingress","prio":0,"dev":["lo"]}},
        {"chain":{"family":"inet","table":"some_inet_table","name":"some_inet_chain",
            "type":"filter","hook":"forward","policy":"accept"}},
        {"rule":{"family":"inet","table":"some_inet_table","chain":"some_inet_chain",
            "expr":[{"flow":{"op":"add","flowtable":"@flowed"}},
        {"match":{"left":{"ct":{"key":"state"}},"right":"established","op":"in"}}]}}]});
    println!("{json}");
    let parsed: Nftables = serde_json::from_value(json).unwrap();
    assert_eq!(expected, parsed);
}

#[test]
fn test_insert() {
    // Equivalent nft command:
    // ```
    // nft 'insert rule inet some_inet_table some_inet_chain position 0
    //   iifname "br-lan" oifname "wg_exit" counter accept'
    // ```
    let expected: Nftables = Nftables {
        objects: vec![NfObject::CmdObject(NfCmd::Insert(NfListObject::Rule(
            Rule {
                family: NfFamily::INet,
                table: "some_inet_table".into(),
                chain: "some_inet_chain".into(),
                expr: vec![
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Iifname,
                        })),
                        right: Expression::String("br-lan".into()),
                        op: Operator::EQ,
                    }),
                    Statement::Match(Match {
                        left: Expression::Named(NamedExpression::Meta(Meta {
                            key: MetaKey::Oifname,
                        })),
                        right: Expression::String("wg_exit".into()),
                        op: Operator::EQ,
                    }),
                    Statement::Counter(Counter::Anonymous(None)),
                    Statement::Accept(None),
                ]
                .into(),
                handle: None,
                index: Some(0),
                comment: None,
            },
        )))]
        .into(),
    };
    let json = json!({"nftables":[{"insert":
        {"rule":{"family":"inet","table":"some_inet_table","chain":"some_inet_chain","expr":[
            {"match":{"left":{"meta":{"key":"iifname"}},"right":"br-lan","op":"=="}},
            {"match":{"left":{"meta":{"key":"oifname"}},"right":"wg_exit","op":"=="}},
            {"counter":null},{"accept":null}
        ],"index":0,"comment":null}}}]});
    println!("{json}");
    let parsed: Nftables = serde_json::from_value(json).unwrap();
    assert_eq!(expected, parsed);
}

#[test]
fn test_parsing_of_queue_without_flags() {
    let expected = Nftables {
        objects: Cow::Borrowed(&[NfObject::ListObject(NfListObject::Rule(Rule {
            family: NfFamily::IP,
            table: Cow::Borrowed("test_table"),
            chain: Cow::Borrowed("test_chain"),
            expr: Cow::Borrowed(&[
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(
                        nftables::expr::Payload::PayloadField(nftables::expr::PayloadField {
                            protocol: Cow::Borrowed("udp"),
                            field: Cow::Borrowed("dport"),
                        }),
                    )),
                    right: Expression::Number(20000),
                    op: Operator::EQ,
                }),
                Statement::Queue(Queue {
                    num: Expression::Number(0),
                    flags: None,
                }),
            ]),
            handle: Some(2),
            index: None,
            comment: None,
        }))]),
    };

    let json = json!({
        "nftables": [
            {
                "rule": {
                    "family": "ip",
                    "table": "test_table",
                    "chain": "test_chain",
                    "handle": 2,
                    "expr": [
                    {
                        "match": {
                            "op": "==",
                            "left": {
                                "payload": {
                                    "protocol": "udp",
                                    "field": "dport"
                                }
                            },
                            "right": 20000
                        }
                    },
                    {
                        "queue": {
                            "num": 0
                        }
                    }
                ]
                }
            }
        ]
    });

    let parsed: Nftables = serde_json::from_value(json).unwrap();
    assert_eq!(expected, parsed);
}

#[test]
fn test_queue_json_serialisation() {
    let queue = Statement::Queue(Queue {
        num: Expression::Number(0),
        flags: None,
    });

    let expected_json = String::from(r#"{"queue":{"num":0}}"#);
    assert_eq!(expected_json, serde_json::to_string(&queue).unwrap());
}

#[test]
fn test_parse_payload() {
    let expected = Nftables {
        objects: Cow::Borrowed(&[NfObject::ListObject(NfListObject::Rule(Rule {
            family: NfFamily::IP,
            table: Cow::Borrowed("test_table"),
            chain: Cow::Borrowed("test_chain"),
            expr: Cow::Borrowed(&[
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(
                        nftables::expr::Payload::PayloadField(nftables::expr::PayloadField {
                            protocol: Cow::Borrowed("udp"),
                            field: Cow::Borrowed("dport"),
                        }),
                    )),
                    right: Expression::Number(20000),
                    op: Operator::EQ,
                }),
                Statement::Match(Match {
                    left: Expression::Named(NamedExpression::Payload(
                        nftables::expr::Payload::PayloadRaw(nftables::expr::PayloadRaw {
                            base: nftables::expr::PayloadBase::TH,
                            offset: 10,
                            len: 4,
                        }),
                    )),
                    right: Expression::Number(20),
                    op: Operator::EQ,
                }),
            ]),
            handle: Some(2),
            index: None,
            comment: None,
        }))]),
    };

    let json = json!({
        "nftables": [
            {
                "rule": {
                    "family": "ip",
                    "table": "test_table",
                    "chain": "test_chain",
                    "handle": 2,
                    "expr": [
                    {
                        "match": {
                            "op": "==",
                            "left": {
                                "payload": {
                                    "protocol": "udp",
                                    "field": "dport"
                                }
                            },
                            "right": 20000
                        }
                    },
                    {
                        "match": {
                            "op": "==",
                            "left": {
                                "payload": {
                                    "base": "th",
                                    "offset": 10,
                                    "len": 4
                                }
                            },
                            "right": 20
                        }
                    },
                ]
                }
            }
        ]
    });

    let parsed: Nftables = serde_json::from_value(json).unwrap();
    assert_eq!(expected, parsed);
}

#[test]
fn test_bit_flags() {
    let expected = NfListObject::Rule(Rule {
        family: NfFamily::INet,
        table: Cow::Borrowed("test_table"),
        chain: Cow::Borrowed("input"),
        expr: Cow::Owned(vec![Statement::Match(Match {
            op: Operator::EQ,
            left: Expression::BinaryOperation(Box::new(BinaryOperation::AND(
                Expression::Named(NamedExpression::Payload(
                    nftables::expr::Payload::PayloadField(nftables::expr::PayloadField {
                        protocol: Cow::Borrowed("tcp"),
                        field: Cow::Borrowed("flags"),
                    }),
                )),
                Expression::BinaryOperation(Box::new(BinaryOperation::OR(vec![
                    Expression::String(Cow::Borrowed("fin")),
                    Expression::String(Cow::Borrowed("syn")),
                    Expression::String(Cow::Borrowed("rst")),
                    Expression::String(Cow::Borrowed("ack")),
                ]))),
            ))),
            right: Expression::String(Cow::Borrowed("syn")),
        })]),
        handle: Some(27),
        index: None,
        comment: None,
    });

    let json = json!({
    "rule": {
      "family": "inet",
      "table": "test_table",
      "chain": "input",
      "handle": 27,
      "expr": [
        {
          "match": {
            "op": "==",
            "left": {
              "&": [
                {
                  "payload": {
                    "protocol": "tcp",
                    "field": "flags"
                  }
                },
                {
                  "|": [
                    "fin",
                    "syn",
                    "rst",
                    "ack"
                  ]
                }
              ]
            },
            "right": "syn"
          }
        }
      ]
    }
    });

    let parsed: NfListObject = serde_json::from_value(json).unwrap();
    assert_eq!(expected, parsed);
}

#[test]
/// Named verdict maps (`type ... : verdict`), e.g. created by docker (#237).
/// Uses `resources/test/json/verdict-map.json`, listed by nftables 1.1.3.
fn test_verdict_map() {
    let file = std::fs::File::open("resources/test/json/verdict-map.json").unwrap();
    let nftables: Nftables = serde_json::from_reader(file).unwrap();

    let maps: Vec<&Map> = nftables
        .objects
        .iter()
        .filter_map(|object| match object {
            NfObject::ListObject(NfListObject::Map(map)) => Some(map.as_ref()),
            _ => None,
        })
        .collect();
    assert_eq!(2, maps.len());
    for map in &maps {
        assert_eq!(SetTypeValue::Single(SetType::Verdict), map.map);
    }
    assert_eq!(None, maps[0].elem);

    let element = |key: u32, verdict: expr::Verdict<'static>| {
        Expression::List(vec![Expression::Number(key), Expression::Verdict(verdict)])
    };
    let target = || stmt::JumpTarget {
        target: "web".into(),
    };
    assert_eq!(
        Some(Cow::Owned(vec![
            element(22, expr::Verdict::Accept),
            element(23, expr::Verdict::Drop),
            element(80, expr::Verdict::Jump(target())),
            element(8080, expr::Verdict::Goto(target())),
        ])),
        maps[1].elem
    );
}

#[test]
/// Test that CTTimeout policy round-trips as a multi-state map.
fn test_ct_timeout_policy() {
    let mut policy = BTreeMap::new();
    policy.insert(Cow::Borrowed("replied"), 86400u32);
    policy.insert(Cow::Borrowed("unreplied"), 480u32);

    let expected = NfListObject::CTTimeout(CTTimeout {
        family: NfFamily::IP,
        table: Cow::Borrowed("filter"),
        name: Cow::Borrowed("my-tcp-timeout"),
        handle: None,
        protocol: Some(CTHProto::TCP),
        policy: Some(policy),
        l3proto: None,
    });

    let json = json!({
        "ct timeout": {
            "family": "ip",
            "table": "filter",
            "name": "my-tcp-timeout",
            "protocol": "tcp",
            "policy": {
                "replied": 86400,
                "unreplied": 480
            }
        }
    });

    assert_eq!(json, serde_json::to_value(&expected).unwrap());

    let parsed: NfListObject = serde_json::from_value(json).unwrap();
    assert_eq!(expected, parsed);
}

#[test]
/// Relational operators use the symbols from libnftables-json(5), e.g. `LT` is `<`.
fn test_match_operators() {
    for (op, symbol) in [
        (Operator::EQ, "=="),
        (Operator::NEQ, "!="),
        (Operator::LT, "<"),
        (Operator::GT, ">"),
        (Operator::LEQ, "<="),
        (Operator::GEQ, ">="),
        (Operator::IN, "in"),
    ] {
        assert_eq!(json!(symbol), serde_json::to_value(op).unwrap());
        assert_eq!(op, serde_json::from_value(json!(symbol)).unwrap());
    }
}

#[test]
/// Operators of `resources/test/nft/match-ops.nft`, as listed by nftables 1.1.3:
/// `tcp dport < 1024`, `tcp dport > 49151`, `tcp sport <= 1023`,
/// `tcp sport >= 32768`, `udp dport != 53`.
fn test_match_operators_from_nft() {
    let file = std::fs::File::open("resources/test/json/match-ops.json").unwrap();
    let nftables: Nftables = serde_json::from_reader(file).unwrap();
    let ops: Vec<Operator> = nftables
        .objects
        .iter()
        .filter_map(|object| match object {
            NfObject::ListObject(NfListObject::Rule(rule)) => match rule.expr.first() {
                Some(Statement::Match(m)) => Some(m.op),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(
        vec![
            Operator::LT,
            Operator::GT,
            Operator::LEQ,
            Operator::GEQ,
            Operator::NEQ
        ],
        ops
    );
}

#[test]
/// Set statements and `auto-merge`, as listed by nftables 1.1.3:
/// ```text
/// set ipset6 { type ipv6_addr; flags interval; counter; auto-merge; }
/// set ipset4 { type ipv4_addr; limit rate 10/second burst 5 packets; }
/// ```
fn test_set_stmt_and_auto_merge() {
    let counter_set = NfListObject::Set(Box::new(Set {
        family: NfFamily::INet,
        table: "test_table".into(),
        name: "ipset6".into(),
        handle: Some(1),
        set_type: SetTypeValue::Single(SetType::Ipv6Addr),
        flags: Some([SetFlag::Interval].into()),
        stmt: Some(Cow::Owned(vec![Statement::Counter(Counter::Anonymous(
            None,
        ))])),
        auto_merge: Some(true),
        ..Default::default()
    }));
    let counter_json = json!({"set":{"family":"inet","name":"ipset6","table":"test_table","type":"ipv6_addr","handle":1,"flags":["interval"],"auto-merge":true,"stmt":[{"counter":null}]}});

    let limit_set = NfListObject::Set(Box::new(Set {
        family: NfFamily::INet,
        table: "test_table".into(),
        name: "ipset4".into(),
        handle: Some(2),
        set_type: SetTypeValue::Single(SetType::Ipv4Addr),
        stmt: Some(Cow::Owned(vec![Statement::Limit(stmt::Limit {
            rate: 10,
            per: Some("second".into()),
            burst: Some(5),
            rate_unit: None,
            burst_unit: None,
            inv: None,
        })])),
        ..Default::default()
    }));
    let limit_json = json!({"set":{"family":"inet","name":"ipset4","table":"test_table","type":"ipv4_addr","handle":2,"stmt":[{"limit":{"rate":10,"burst":5,"per":"second"}}]}});

    for (object, json) in [(counter_set, counter_json), (limit_set, limit_json)] {
        assert_eq!(json, serde_json::to_value(&object).unwrap());
        let parsed: NfListObject = serde_json::from_value(json).unwrap();
        assert_eq!(object, parsed);
    }
}

#[test]
/// Statements of dynamic set updates and of maps, as listed by nftables 1.1.7:
/// ```text
/// map m { type inet_service : verdict; counter; }
/// tcp dport 22 add @ssh { ip saddr limit rate 10/second burst 5 packets } accept
/// ```
fn test_set_statement_and_map_stmt() {
    let limit = || {
        Statement::Limit(stmt::Limit {
            rate: 10,
            per: Some("second".into()),
            burst: Some(5),
            rate_unit: None,
            burst_unit: None,
            inv: None,
        })
    };
    let set = Statement::Set(stmt::Set {
        op: stmt::SetOp::Add,
        elem: Expression::String("10.0.0.1".into()),
        set: "@ssh".into(),
        stmt: Some(vec![limit()]),
    });
    let set_json = json!({"set":{"op":"add","elem":"10.0.0.1","set":"@ssh","stmt":[{"limit":{"rate":10,"burst":5,"per":"second"}}]}});
    assert_eq!(set_json, serde_json::to_value(&set).unwrap());
    assert_eq!(set, serde_json::from_value(set_json).unwrap());

    let map = NfListObject::Map(Box::new(Map {
        family: NfFamily::INet,
        table: "test_table".into(),
        name: "m".into(),
        set_type: SetTypeValue::Single(SetType::InetService),
        map: SetTypeValue::Single(SetType::Verdict),
        stmt: Some(vec![Statement::Counter(Counter::Anonymous(None))].into()),
        auto_merge: Some(true),
        ..Default::default()
    }));
    let map_json = json!({"map":{"family":"inet","name":"m","table":"test_table","type":"inet_service","map":"verdict","auto-merge":true,"stmt":[{"counter":null}]}});
    assert_eq!(map_json, serde_json::to_value(&map).unwrap());
    assert_eq!(map, serde_json::from_value(map_json).unwrap());
}

#[test]
/// Verdicts are objects like `{"accept": null}`, as in libnftables-json(5).
/// nft rejects plain strings like `"accept"` in verdict maps.
fn test_verdict_expressions() {
    let target = || stmt::JumpTarget {
        target: "web".into(),
    };
    for (verdict, json) in [
        (expr::Verdict::Accept, json!({"accept": null})),
        (expr::Verdict::Drop, json!({"drop": null})),
        (expr::Verdict::Continue, json!({"continue": null})),
        (expr::Verdict::Return, json!({"return": null})),
        (
            expr::Verdict::Jump(target()),
            json!({"jump": {"target": "web"}}),
        ),
        (
            expr::Verdict::Goto(target()),
            json!({"goto": {"target": "web"}}),
        ),
    ] {
        assert_eq!(json, serde_json::to_value(&verdict).unwrap());
        assert_eq!(verdict, serde_json::from_value(json).unwrap());
    }
    // plain strings, as written by nftables-rs <= 0.6, are still accepted
    assert_eq!(
        expr::Verdict::Accept,
        serde_json::from_value(json!("accept")).unwrap()
    );
}

#[test]
/// Anonymous verdict map with all verdict kinds, listed by nftables 1.1.3
/// (`resources/test/json/vmap-verdicts.json`), serializes back unchanged.
fn test_vmap_verdicts_roundtrip() {
    let file = std::fs::File::open("resources/test/json/vmap-verdicts.json").unwrap();
    let json: serde_json::Value = serde_json::from_reader(file).unwrap();
    let nftables: Nftables = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(json, serde_json::to_value(&nftables).unwrap());
}
