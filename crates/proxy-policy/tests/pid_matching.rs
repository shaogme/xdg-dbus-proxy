use dbus_wire::{ByteOrder, Frame, MatchMessage, MatchRule, MessageBuilder, MessageKind};
use proxy_policy::{
    AccessLevel, AliasSpec, BodyPredicate, BroadcastRule, BusManagementCall, ManagementDecision,
    MessageRule, NamePattern, NamePatternKind, OwnerTracker, Policy, PolicyContext, PredicateValue,
    Router, SessionPolicyState,
};

fn context(owners: &OwnerTracker) -> PolicyContext<'_> {
    PolicyContext {
        owners,
        client_unique_name: None,
        client_host_process_id: None,
        client_namespace_process_id: None,
        router: None,
        backend: None,
    }
}

#[derive(Clone, Copy)]
struct ClientProcessIds {
    host: Option<u32>,
    namespace: Option<u32>,
}

fn owners_with_process_id(name: &str, owner: &str, process_id: u32) -> OwnerTracker {
    let mut owners = OwnerTracker::new(8).unwrap();
    owners.begin_snapshot().unwrap();
    owners
        .apply_snapshot_with_process_ids(
            [
                (owner.to_owned(), owner.to_owned()),
                (name.to_owned(), owner.to_owned()),
            ],
            [(owner.to_owned(), process_id)],
        )
        .unwrap();
    owners
}

fn client_context<'a>(
    owners: &'a OwnerTracker,
    client_unique_name: Option<&'a str>,
    client_process_id: Option<u32>,
    router: Option<&'a Router>,
    backend: Option<&'a str>,
) -> PolicyContext<'a> {
    client_context_with_pids(
        owners,
        client_unique_name,
        ClientProcessIds {
            host: client_process_id,
            namespace: client_process_id,
        },
        router,
        backend,
    )
}

fn client_context_with_pids<'a>(
    owners: &'a OwnerTracker,
    client_unique_name: Option<&'a str>,
    client_process_ids: ClientProcessIds,
    router: Option<&'a Router>,
    backend: Option<&'a str>,
) -> PolicyContext<'a> {
    PolicyContext {
        owners,
        client_unique_name,
        client_host_process_id: client_process_ids.host,
        client_namespace_process_id: client_process_ids.namespace,
        router,
        backend,
    }
}

fn authorize_ownership(
    policy: &Policy,
    member: &str,
    signature: &str,
    name: &str,
    context: PolicyContext<'_>,
) -> ManagementDecision {
    let mut body = MessageBuilder::encode_string(name, ByteOrder::Little).unwrap();
    if signature == "su" {
        while body.len() % 4 != 0 {
            body.push(0);
        }
        body.extend_from_slice(&0u32.to_le_bytes());
    }
    let frame = Frame::parse(
        MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member(member)
            .destination("org.freedesktop.DBus")
            .signature(signature)
            .body(body)
            .build()
            .unwrap(),
        1024,
    )
    .unwrap();
    let call = BusManagementCall::new(member, signature, Some(name.to_owned()));

    policy.authorize_management_call(
        frame.header(),
        &call,
        &mut SessionPolicyState::default(),
        context,
    )
}

#[test]
fn access_requires_the_current_owner_process_id_and_exact_rules_stay_independent() {
    let service = "org.example.Worker-42-0007";
    let owners = owners_with_process_id(service, ":1.9", 42);
    let wrong_owner = owners_with_process_id(service, ":1.9", 41);
    let mut policy = Policy::new();
    policy
        .add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
        )
        .unwrap();

    assert_eq!(
        policy.level_for(service, context(&owners)),
        Some(AccessLevel::Talk)
    );
    assert_eq!(policy.level_for(service, context(&wrong_owner)), None);
    assert_eq!(
        policy.level_for(service, context(&OwnerTracker::new(8).unwrap())),
        None
    );

    let mut exact_policy = Policy::new();
    exact_policy
        .add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::Exact, service).unwrap(),
        )
        .unwrap();
    assert_eq!(
        exact_policy.level_for(service, context(&OwnerTracker::new(8).unwrap())),
        Some(AccessLevel::Talk)
    );
}

#[test]
fn call_body_and_unique_owner_inheritance_use_the_same_pid_check() {
    let service = "org.example.Worker-42-4294967296";
    let owners = owners_with_process_id(service, ":1.9", 42);
    let wrong_owner = owners_with_process_id(service, ":1.9", 41);
    let predicate =
        BodyPredicate::equals(0, 's', PredicateValue::String(String::from("approved"))).unwrap();
    let rule = MessageRule::new(
        NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
        None,
        Some(String::from("org.example.Worker")),
        Some(String::from("Run")),
    )
    .unwrap()
    .with_arguments(vec![predicate], None)
    .unwrap();
    let mut policy = Policy::new();
    policy.add_call_rule(rule);
    let call = Frame::parse(
        MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .destination(service)
            .path("/org/example/Worker")
            .interface("org.example.Worker")
            .member("Run")
            .signature("s")
            .body(MessageBuilder::encode_string("approved", ByteOrder::Little).unwrap())
            .build()
            .unwrap(),
        1024,
    )
    .unwrap();

    assert!(policy.allows_call_with_body(
        service,
        call.header(),
        &call.bytes()[call.header().header_len()..],
        context(&owners),
    ));
    assert!(!policy.allows_call_with_body(
        service,
        call.header(),
        &call.bytes()[call.header().header_len()..],
        context(&wrong_owner),
    ));
    assert_eq!(
        policy.level_for(":1.9", context(&owners)),
        Some(AccessLevel::Talk)
    );
    assert_eq!(policy.level_for(":1.9", context(&wrong_owner)), None);
}

#[test]
fn broadcast_rules_check_the_sender_owner_process_id() {
    let service = "org.example.Worker-42-1";
    let owners = owners_with_process_id(service, ":1.9", 42);
    let wrong_owner = owners_with_process_id(service, ":1.9", 41);
    let mut policy = Policy::new();
    policy.add_broadcast_rule(BroadcastRule::new(
        MessageRule::new(
            NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
            None,
            Some(String::from("org.example.Events")),
            Some(String::from("Changed")),
        )
        .unwrap(),
    ));
    let signal = Frame::parse(
        MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Events")
            .interface("org.example.Events")
            .member("Changed")
            .sender(":1.9")
            .build()
            .unwrap(),
        1024,
    )
    .unwrap();
    let mut session = SessionPolicyState::default();
    assert!(session.register_subscription(MatchRule::parse("type='signal'").unwrap()));
    let message = MatchMessage {
        header: signal.header(),
        arguments: &[],
    };

    assert!(policy.allows_broadcast_signal(message, &session, context(&owners)));
    assert!(!policy.allows_broadcast_signal(message, &session, context(&wrong_owner)));
}

#[test]
fn aliases_use_the_pid_from_their_source_owner_on_the_target_backend() {
    let source = "org.internal.Worker-42-1";
    let visible = "org.public.Worker-42-0007";
    let owners = owners_with_process_id(source, ":1.9", 42);
    let router = Router::new(
        [String::from("host"), String::from("container")],
        Some(String::from("host")),
        Vec::new(),
        Vec::new(),
        vec![AliasSpec::new("host", source, visible)],
    )
    .unwrap();
    let mut policy = Policy::new();
    policy
        .add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::PidId, "org.public.Worker").unwrap(),
        )
        .unwrap();
    let host_context = PolicyContext {
        owners: &owners,
        client_unique_name: None,
        client_host_process_id: None,
        client_namespace_process_id: None,
        router: Some(&router),
        backend: Some("host"),
    };
    let container_context = PolicyContext {
        backend: Some("container"),
        ..host_context
    };

    assert_eq!(
        policy.level_for(visible, host_context),
        Some(AccessLevel::Talk)
    );
    assert_eq!(policy.level_for(visible, container_context), None);
    assert!(policy.requires_pid_id_for_backend_name(source, &router, "host"));
    assert!(!policy.requires_pid_id_for_backend_name(source, &router, "container"));
}

#[test]
fn request_name_uses_the_authenticated_pid_without_an_owner_entry() {
    let name = "org.example.Worker-42-1";
    let pattern = NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap();
    let mut policy = Policy::new();
    policy.add_access(AccessLevel::Own, pattern).unwrap();
    let owners = OwnerTracker::new(8).unwrap();
    let context = client_context(&owners, Some(":1.5"), Some(42), None, None);

    assert_eq!(
        authorize_ownership(&policy, "RequestName", "su", name, context),
        ManagementDecision::Forward {
            output_signature: "u"
        }
    );

    let mut pending = OwnerTracker::new(8).unwrap();
    pending.begin_snapshot().unwrap();
    assert_eq!(
        authorize_ownership(
            &policy,
            "RequestName",
            "su",
            name,
            client_context(&pending, Some(":1.5"), Some(42), None, None),
        ),
        ManagementDecision::Forward {
            output_signature: "u"
        }
    );
}

#[test]
fn request_name_rejects_a_pid_mismatch_even_when_owner_state_disagrees() {
    let pattern = NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap();
    let mut policy = Policy::new();
    policy.add_access(AccessLevel::Own, pattern).unwrap();
    let unowned = OwnerTracker::new(8).unwrap();
    let mut pending = OwnerTracker::new(8).unwrap();
    pending.begin_snapshot().unwrap();
    let tracked = owners_with_process_id("org.example.Worker-42-1", ":1.9", 42);

    for owners in [&unowned, &pending, &tracked] {
        assert_eq!(
            authorize_ownership(
                &policy,
                "RequestName",
                "su",
                "org.example.Worker-41-1",
                client_context(owners, Some(":1.5"), Some(42), None, None),
            ),
            ManagementDecision::Deny
        );
    }
}

#[test]
fn current_client_pid_overrides_its_tracked_owner_pid() {
    let service = "org.example.Worker-42-1";
    let owners = owners_with_process_id(service, ":1.9", 41);
    let mut policy = Policy::new();
    policy
        .add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
        )
        .unwrap();
    let context = client_context(&owners, Some(":1.9"), Some(42), None, None);

    assert_eq!(policy.level_for(service, context), Some(AccessLevel::Talk));
}

#[test]
fn other_clients_continue_to_use_the_owner_tracker_pid() {
    let service = "org.example.Worker-99-1";
    let owners = owners_with_process_id(service, ":1.9", 99);
    let mut policy = Policy::new();
    policy
        .add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
        )
        .unwrap();
    let context = client_context(&owners, Some(":1.5"), Some(42), None, None);

    assert_eq!(policy.level_for(service, context), Some(AccessLevel::Talk));
}

#[test]
fn aliased_ownership_requests_match_the_visible_name_and_requester_pid() {
    let source = "org.internal.Worker-42-1";
    let visible = "org.public.Worker-42-7";
    let owners = OwnerTracker::new(8).unwrap();
    let router = Router::new(
        [String::from("host"), String::from("container")],
        Some(String::from("host")),
        Vec::new(),
        Vec::new(),
        vec![AliasSpec::new("host", source, visible)],
    )
    .unwrap();
    let mut policy = Policy::new();
    policy
        .add_access(
            AccessLevel::Own,
            NamePattern::new(NamePatternKind::PidId, "org.public.Worker").unwrap(),
        )
        .unwrap();
    let context = client_context_with_pids(
        &owners,
        Some(":1.5"),
        ClientProcessIds {
            host: Some(4100),
            namespace: Some(42),
        },
        Some(&router),
        Some("host"),
    );

    assert_eq!(
        authorize_ownership(&policy, "RequestName", "su", visible, context),
        ManagementDecision::Forward {
            output_signature: "u"
        }
    );
    assert_eq!(
        authorize_ownership(
            &policy,
            "RequestName",
            "su",
            "org.public.Worker-41-7",
            context,
        ),
        ManagementDecision::Deny
    );
}

#[test]
fn ownership_requests_use_only_the_namespace_process_id() {
    let mut policy = Policy::new();
    policy
        .add_access(
            AccessLevel::Own,
            NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
        )
        .unwrap();
    let owners = OwnerTracker::new(8).unwrap();
    let context = client_context_with_pids(
        &owners,
        Some(":1.5"),
        ClientProcessIds {
            host: Some(4100),
            namespace: Some(42),
        },
        None,
        None,
    );

    for (member, signature) in [("RequestName", "su"), ("ReleaseName", "s")] {
        assert!(matches!(
            authorize_ownership(
                &policy,
                member,
                signature,
                "org.example.Worker-42-1",
                context,
            ),
            ManagementDecision::Forward { .. }
        ));
        assert_eq!(
            authorize_ownership(
                &policy,
                member,
                signature,
                "org.example.Worker-4100-1",
                context,
            ),
            ManagementDecision::Deny
        );
    }

    let missing_namespace_pid = client_context_with_pids(
        &owners,
        Some(":1.5"),
        ClientProcessIds {
            host: Some(42),
            namespace: None,
        },
        None,
        None,
    );
    assert_eq!(
        authorize_ownership(
            &policy,
            "RequestName",
            "su",
            "org.example.Worker-42-1",
            missing_namespace_pid,
        ),
        ManagementDecision::Deny
    );
}

#[test]
fn general_owner_pid_matching_continues_to_use_the_host_process_id() {
    let service = "org.example.Worker-4100-1";
    let owners = owners_with_process_id(service, ":1.5", 99);
    let mut policy = Policy::new();
    policy
        .add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
        )
        .unwrap();
    let context = client_context_with_pids(
        &owners,
        Some(":1.5"),
        ClientProcessIds {
            host: Some(4100),
            namespace: Some(42),
        },
        None,
        None,
    );

    assert_eq!(policy.level_for(service, context), Some(AccessLevel::Talk));
    assert_eq!(policy.level_for("org.example.Worker-42-1", context), None);
}

#[test]
fn release_name_uses_requester_pid_and_its_single_string_signature() {
    let mut policy = Policy::new();
    policy
        .add_access(
            AccessLevel::Own,
            NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
        )
        .unwrap();
    let owners = OwnerTracker::new(8).unwrap();
    let context = client_context(&owners, Some(":1.5"), Some(42), None, None);

    assert_eq!(
        authorize_ownership(
            &policy,
            "ReleaseName",
            "s",
            "org.example.Worker-42-1",
            context
        ),
        ManagementDecision::Forward {
            output_signature: "u"
        }
    );
    assert_eq!(
        authorize_ownership(
            &policy,
            "ReleaseName",
            "su",
            "org.example.Worker-42-1",
            context
        ),
        ManagementDecision::InvalidRequest
    );
}

#[test]
fn missing_or_zero_client_pid_denies_pid_id_but_keeps_exact_and_namespace_own_rules() {
    let owners = OwnerTracker::new(8).unwrap();
    let name = "org.example.Worker-42-1";
    let mut pid_policy = Policy::new();
    pid_policy
        .add_access(
            AccessLevel::Own,
            NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
        )
        .unwrap();

    for client_process_id in [None, Some(0)] {
        assert_eq!(
            authorize_ownership(
                &pid_policy,
                "RequestName",
                "su",
                name,
                client_context(&owners, Some(":1.5"), client_process_id, None, None),
            ),
            ManagementDecision::Deny
        );
    }

    let mut exact_policy = Policy::new();
    exact_policy
        .add_access(
            AccessLevel::Own,
            NamePattern::new(NamePatternKind::Exact, name).unwrap(),
        )
        .unwrap();
    assert!(matches!(
        authorize_ownership(
            &exact_policy,
            "RequestName",
            "su",
            name,
            client_context(&owners, Some(":1.5"), None, None, None),
        ),
        ManagementDecision::Forward { .. }
    ));

    let mut namespace_policy = Policy::new();
    namespace_policy
        .add_access(
            AccessLevel::Own,
            NamePattern::new(NamePatternKind::Namespace, "org.example").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        authorize_ownership(
            &namespace_policy,
            "RequestName",
            "su",
            name,
            client_context(&owners, Some(":1.5"), None, None, None),
        ),
        ManagementDecision::Forward { .. }
    ));
}
