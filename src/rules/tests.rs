use super::*;

fn rule(
    name: &str,
    scope: EnumerationScope,
    location: MatchLocation,
    words: &[&str],
) -> ClassifierRule {
    ClassifierRule {
        rule_name: name.into(),
        enumeration_scope: scope,
        match_location: location,
        word_list: words.iter().map(|s| s.to_string()).collect(),
        triage: Triage::Red,
        ..ClassifierRule::default()
    }
}

fn file_rule(name: &str, words: &[&str]) -> ClassifierRule {
    rule(
        name,
        EnumerationScope::FileEnumeration,
        MatchLocation::FileName,
        words,
    )
}

fn content_rule(name: &str, words: &[&str]) -> ClassifierRule {
    rule(
        name,
        EnumerationScope::ContentsEnumeration,
        MatchLocation::FileContentAsString,
        words,
    )
}

fn relay(name: &str, targets: &[&str]) -> ClassifierRule {
    ClassifierRule {
        match_action: MatchAction::Relay,
        relay_targets: targets.iter().map(|s| s.to_string()).collect(),
        ..file_rule(name, &[".*"])
    }
}

fn run(rules: &RuleSet, path: &str, content: &[u8]) -> Evaluation {
    rules
        .evaluate_file(
            FileContext {
                path,
                size: content.len() as u64,
            },
            Some(content),
            &EvaluationOptions::default(),
        )
        .unwrap()
}

#[test]
fn all_upstream_default_classifiers_compile_and_are_embedded() {
    let rules = RuleSet::bundled().unwrap();
    assert_eq!(bundled::SOURCES.len(), 86);
    assert_eq!(rules.len(), 88);
    let shares = rules
        .rules()
        .filter(|r| r.enumeration_scope == EnumerationScope::ShareEnumeration)
        .count();
    assert_eq!(shares, 3);
}

#[test]
fn bundled_sensitive_extensions_match_case_insensitively_including_backups() {
    let rules = RuleSet::bundled().unwrap();
    for path in [
        "/audit/credentials.kdbx",
        r"\\server\share\credentials.KDBX",
        "/audit/credentials.kdbx.BAK",
    ] {
        let output = run(&rules, path, b"dummy");
        assert!(
            output
                .matches
                .iter()
                .any(|r| r.rule_name == "KeepPassMgrsByExtension"),
            "{path}: {output:?}"
        );
    }
}

#[test]
fn bundled_content_relays_find_config_passwords() {
    let rules = RuleSet::bundled().unwrap();
    let file = FileContext {
        path: "/audit/application.config",
        size: 25,
    };
    assert!(
        rules
            .evaluate_file(file, None, &EvaluationOptions::default())
            .unwrap()
            .needs_content
    );
    let output = run(&rules, file.path, br#"password = "correct horse";"#);
    assert!(!output.matches.is_empty(), "{output:?}");
}

#[test]
fn discard_precedence_is_independent_of_declaration_order() {
    let rules = RuleSet::new(vec![
        file_rule("keep", &["secret"]),
        ClassifierRule {
            match_action: MatchAction::Discard,
            ..file_rule("discard", &["secret"])
        },
    ])
    .unwrap();
    let output = run(&rules, "/secret.txt", b"password");
    assert!(output.discarded);
    assert!(output.matches.is_empty());
    assert!(!output.needs_content);
}

#[test]
fn content_classifiers_are_not_run_without_a_matching_relay() {
    let rules = RuleSet::new(vec![content_rule("content", &["password"])]).unwrap();
    assert!(run(&rules, "foo.txt", b"password").matches.is_empty());
    let rules = RuleSet::new(vec![
        relay("relay", &["content"]),
        content_rule("content", &["password"]),
    ])
    .unwrap();
    let before = rules
        .evaluate_file(
            FileContext {
                path: "foo.txt",
                size: 8,
            },
            None,
            &EvaluationOptions::default(),
        )
        .unwrap();
    assert!(before.needs_content);
    assert_eq!(run(&rules, "foo.txt", b"password").matches.len(), 1);
}

#[test]
fn duplicate_relays_emit_one_match_per_rule() {
    let rules = RuleSet::new(vec![
        relay("first", &["content"]),
        relay("second", &["content"]),
        content_rule("content", &["password"]),
    ])
    .unwrap();
    assert_eq!(run(&rules, "foo", b"password").matches.len(), 1);
}

#[test]
fn missing_targets_cycles_and_duplicate_names_are_load_errors() {
    assert!(RuleSet::new(vec![relay("first", &["absent"])]).is_err());
    assert!(
        RuleSet::new(vec![
            relay("first", &["second"]),
            relay("second", &["first"])
        ])
        .is_err()
    );
    assert!(
        RuleSet::new(vec![
            file_rule("duplicate", &["one"]),
            file_rule("duplicate", &["two"])
        ])
        .is_err()
    );
}

#[test]
fn interest_filter_keeps_the_relay_graph_but_filters_findings() {
    let rules = RuleSet::new(vec![
        relay("relay", &["green", "black"]),
        ClassifierRule {
            triage: Triage::Green,
            ..content_rule("green", &["secret"])
        },
        ClassifierRule {
            triage: Triage::Black,
            ..content_rule("black", &["secret"])
        },
    ])
    .unwrap();
    for interest in 1..=3 {
        let options = EvaluationOptions {
            interest_level: interest,
            ..Default::default()
        };
        let file = FileContext {
            path: "file",
            size: 6,
        };
        assert!(
            rules
                .evaluate_file(file, None, &options)
                .unwrap()
                .needs_content
        );
        let output = rules
            .evaluate_file(file, Some(b"secret"), &options)
            .unwrap();
        assert_eq!(
            output
                .matches
                .iter()
                .map(|r| r.rule_name.as_str())
                .collect::<Vec<_>>(),
            vec!["black"]
        );
    }
}

#[test]
fn postmatch_discards_apply_to_content_and_filename_matches() {
    let rules = RuleSet::new(vec![
        relay("relay", &["content"]),
        content_rule("content", &["password"]),
        ClassifierRule {
            enumeration_scope: EnumerationScope::PostMatch,
            match_action: MatchAction::Discard,
            ..file_rule("false-positive", &["example"])
        },
    ])
    .unwrap();
    assert!(run(&rules, "example.config", b"password").discarded);
    assert_eq!(
        run(&rules, "application.config", b"password").matches.len(),
        1
    );
}

#[test]
fn content_size_limit_is_inclusive_and_does_not_parse_prefixes() {
    let rules = RuleSet::new(vec![
        relay("relay", &["content"]),
        content_rule("content", &["secret"]),
    ])
    .unwrap();
    let options = EvaluationOptions {
        max_content_size: 6,
        ..Default::default()
    };
    assert_eq!(
        rules
            .evaluate_file(
                FileContext { path: "x", size: 6 },
                Some(b"secret"),
                &options
            )
            .unwrap()
            .matches
            .len(),
        1
    );
    let output = rules
        .evaluate_file(
            FileContext { path: "x", size: 7 },
            Some(b"secret!"),
            &options,
        )
        .unwrap();
    assert!(!output.needs_content);
    assert!(output.matches.is_empty());
    let truncated = rules
        .evaluate_file(FileContext { path: "x", size: 6 }, Some(b"secre"), &options)
        .unwrap();
    assert!(truncated.matches.is_empty());
    assert!(truncated.needs_content);
}

#[test]
fn windows_path_rules_also_match_unix_local_paths() {
    let rules = RuleSet::bundled().unwrap();
    for path in [
        r"C:\Windows\System32",
        "/Windows/System32",
        "/source/node_modules",
    ] {
        assert!(
            rules
                .evaluate_directory(path, &EvaluationOptions::default())
                .unwrap()
                .discarded,
            "{path}"
        );
    }
    assert!(
        !rules
            .evaluate_directory("/audit/configuration", &EvaluationOptions::default())
            .unwrap()
            .discarded
    );
}

#[test]
fn share_discard_rules_see_the_full_unc_path() {
    let rules = RuleSet::bundled().unwrap();
    assert!(
        rules
            .evaluate_share(r"\\server\IPC$", &EvaluationOptions::default())
            .unwrap()
            .discarded
    );
    assert!(
        !rules
            .evaluate_share(r"\\server\finance", &EvaluationOptions::default())
            .unwrap()
            .discarded
    );
}

#[test]
fn utf16_utf32_and_utf8_boms_match_the_same_contents() {
    let rules = RuleSet::new(vec![
        relay("relay", &["content"]),
        content_rule("content", &["password"]),
    ])
    .unwrap();
    let text = "password=é中文";
    let mut encodings = vec![
        text.as_bytes().to_vec(),
        [b"\xef\xbb\xbf".as_slice(), text.as_bytes()].concat(),
    ];
    for little in [false, true] {
        let mut utf16 = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for word in text.encode_utf16() {
            utf16.extend(if little {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            });
        }
        encodings.push(utf16);
        let mut utf32 = if little {
            vec![0xff, 0xfe, 0, 0]
        } else {
            vec![0, 0, 0xfe, 0xff]
        };
        for value in text.chars().map(|c| c as u32) {
            utf32.extend(if little {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            });
        }
        encodings.push(utf32);
    }
    for bytes in encodings {
        let output = run(&rules, "settings.config", &bytes);
        assert_eq!(output.matches.len(), 1);
        assert_eq!(output.matches[0].context, text);
    }
}

#[test]
fn unicode_context_respects_character_boundaries_and_includes_entire_match() {
    let rules = RuleSet::new(vec![file_rule("unicode", &["SECRET"])]).unwrap();
    let options = EvaluationOptions {
        context_bytes: 1,
        ..Default::default()
    };
    let output = rules
        .evaluate_file(
            FileContext {
                path: "中文SECRETéé",
                size: 0,
            },
            None,
            &options,
        )
        .unwrap();
    assert_eq!(output.matches[0].context, "SECRET");
    let options = EvaluationOptions {
        context_bytes: 0,
        ..Default::default()
    };
    assert_eq!(
        rules
            .evaluate_file(
                FileContext {
                    path: "SECRET",
                    size: 0
                },
                None,
                &options
            )
            .unwrap()
            .matches[0]
            .context,
        ""
    );
}

#[test]
fn legacy_exact_patterns_remain_regexes_and_alternatives_are_fully_anchored() {
    let rules = RuleSet::new(vec![ClassifierRule {
        word_list_type: WordListType::Exact,
        ..file_rule("exact", &[r"a\.txt|b\.txt"])
    }])
    .unwrap();
    assert_eq!(run(&rules, "A.TXT", b"").matches.len(), 1);
    assert!(run(&rules, "A.TXTx", b"").matches.is_empty());
    assert!(run(&rules, "xb.txt", b"").matches.is_empty());
}

#[test]
fn dotnet_style_lookaround_and_backreferences_use_bounded_fallback() {
    let rules = RuleSet::new(vec![
        file_rule("lookbehind", &[r"(?<=secret-)\w+"]),
        file_rule("backreference", &[r"(pass)\1"]),
    ])
    .unwrap();
    assert_eq!(
        run(&rules, "secret-file", b"").matches[0].rule_name,
        "lookbehind"
    );
    assert_eq!(
        run(&rules, "passpass", b"").matches[0].rule_name,
        "backreference"
    );
}

#[test]
fn byte_content_length_and_md5_are_implemented() {
    let rules = RuleSet::new(vec![
        relay("relay", &["binary", "hash", "size"]),
        ClassifierRule {
            match_location: MatchLocation::FileContentAsBytes,
            ..content_rule("binary", &[r"\xff\x00"])
        },
        ClassifierRule {
            match_location: MatchLocation::FileMD5,
            match_md5: Some(format!("{:X}", Md5::digest([0xff, 0]))),
            word_list: vec![],
            ..content_rule("hash", &[])
        },
        ClassifierRule {
            match_location: MatchLocation::FileLength,
            match_length: 2,
            word_list: vec![],
            ..content_rule("size", &[])
        },
    ])
    .unwrap();
    let output = run(&rules, "file.bin", &[0xff, 0]);
    assert_eq!(output.matches.len(), 3);
    assert_eq!(output.matches[0].context, "ff 00");
}

#[test]
fn domain_users_are_literal_and_rules_remain_reusable() {
    let mut rules = RuleSet::new(vec![
        relay("relay", &["content"]),
        content_rule("content", &["password"]),
    ])
    .unwrap();
    rules
        .append_domain_users(&["svc.account$".into()], &["content".into()])
        .unwrap();
    assert_eq!(run(&rules, "file", b"svc.account$").matches.len(), 1);
    assert!(run(&rules, "file", b"svcxaccount").matches.is_empty());
    assert_eq!(run(&rules, "file", b"password").matches.len(), 1);
}

#[test]
fn invalid_unsupported_and_nonsensical_rules_fail_early() {
    assert!(RuleSet::new(vec![file_rule("regex", &["["])]).is_err());
    assert!(
        RuleSet::new(vec![ClassifierRule {
            match_action: MatchAction::EnterArchive,
            ..file_rule("archive", &["zip"])
        }])
        .is_err()
    );
    assert!(
        RuleSet::new(vec![ClassifierRule {
            enumeration_scope: EnumerationScope::PostMatch,
            ..file_rule("post", &["foo"])
        }])
        .is_err()
    );
    assert!(
        RuleSet::new(vec![ClassifierRule {
            match_location: MatchLocation::FileMD5,
            match_md5: Some("not a hash".into()),
            ..file_rule("md5", &["foo"])
        }])
        .is_err()
    );
}

#[test]
fn rules_can_be_loaded_from_an_upstream_pascal_case_document() {
    let rules = RuleSet::from_toml(
        r#"
[[ClassifierRules]]
RuleName = "custom"
EnumerationScope = "FileEnumeration"
MatchLocation = "FileName"
WordListType = "Exact"
WordList = ['secret\.txt']
MatchAction = "Snaffle"
Triage = "Black"
"#,
    )
    .unwrap();
    assert_eq!(
        run(&rules, "SECRET.TXT", b"nothing").matches[0].triage,
        Triage::Black
    );
}

#[test]
fn rule_set_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RuleSet>();
}

#[test]
fn precancelled_and_expired_rule_evaluations_fail_explicitly() {
    let rules = RuleSet::new(vec![file_rule("keep", &[".*"])]).unwrap();
    let cancellation = tokio_util::sync::CancellationToken::new();
    cancellation.cancel();
    let options = EvaluationOptions {
        cancellation: Some(cancellation),
        ..Default::default()
    };
    assert!(matches!(
        rules.evaluate_file(
            FileContext {
                path: "file",
                size: 0
            },
            None,
            &options
        ),
        Err(RuleError::Cancelled)
    ));
    assert!(matches!(
        rules.evaluate_directory("path", &options),
        Err(RuleError::Cancelled)
    ));
    assert!(matches!(
        rules.evaluate_share("path", &options),
        Err(RuleError::Cancelled)
    ));
    let options = EvaluationOptions {
        deadline: Some(std::time::Instant::now()),
        ..Default::default()
    };
    assert!(matches!(
        rules.evaluate_file(
            FileContext {
                path: "file",
                size: 0
            },
            None,
            &options
        ),
        Err(RuleError::DeadlineExceeded)
    ));
}

#[test]
fn pending_content_and_hash_discards_gate_metadata_keeps() {
    for scope in [
        EnumerationScope::FileEnumeration,
        EnumerationScope::PostMatch,
    ] {
        for location in [MatchLocation::FileContentAsString, MatchLocation::FileMD5] {
            let rules = RuleSet::new(vec![
                file_rule("keep", &[".*"]),
                ClassifierRule {
                    enumeration_scope: scope,
                    match_action: MatchAction::Discard,
                    match_location: location,
                    match_md5: Some(format!("{:x}", Md5::digest(b"discard me"))),
                    ..content_rule("discard", &["discard me"])
                },
            ])
            .unwrap();
            let metadata = rules
                .evaluate_file(
                    FileContext {
                        path: "file",
                        size: 10,
                    },
                    None,
                    &EvaluationOptions::default(),
                )
                .unwrap();
            assert!(metadata.needs_content);
            assert!(metadata.matches.is_empty());
            let discarded = run(&rules, "file", b"discard me");
            assert!(discarded.discarded);
            assert!(discarded.matches.is_empty());
            assert_eq!(run(&rules, "file", b"keep me").matches.len(), 1);
        }
    }
}

#[test]
fn deep_relay_chains_use_no_call_stack_recursion() {
    let mut sources = vec![file_rule("leaf", &["secret"])];
    for index in 0..1024 {
        let target = if index == 0 {
            "leaf".into()
        } else {
            format!("relay-{}", index - 1)
        };
        sources.push(relay(&format!("relay-{index}"), &[&target]));
    }
    sources.reverse();
    let rules = RuleSet::new(sources).unwrap();
    let output = run(&rules, "secret", b"");
    assert_eq!(output.matches.len(), 1);
    assert_eq!(output.matches[0].rule_name, "leaf");
}

#[test]
fn check_for_keys_uses_native_parser_and_does_not_report_public_certificates() {
    let rules = RuleSet::new(vec![ClassifierRule {
        match_action: MatchAction::CheckForKeys,
        ..file_rule("keys", &[".*"])
    }])
    .unwrap();
    let private = include_bytes!("../../tests/fixtures/certificates/private.pem");
    let public = include_bytes!("../../tests/fixtures/certificates/public.pem");
    let before = rules
        .evaluate_file(
            FileContext {
                path: "key.pem",
                size: private.len() as u64,
            },
            None,
            &EvaluationOptions::default(),
        )
        .unwrap();
    assert!(before.needs_content);
    assert_eq!(run(&rules, "key.pem", private).matches.len(), 1);
    assert!(run(&rules, "public.pem", public).matches.is_empty());
}
