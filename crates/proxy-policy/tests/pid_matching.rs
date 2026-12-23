use dbus_wire::{ByteOrder, Frame, MatchMessage, MatchRule, MessageBuilder, MessageKind};
use proxy_policy::{
    AccessLevel, AliasSpec, BodyPredicate, BroadcastRule, MessageRule, NamePattern,
    NamePatternKind, OwnerTracker, Policy, PolicyContext, PredicateValue, Router,
    SessionPolicyState,
};

fn context(owners: &OwnerTracker) -> PolicyContext<'_> {
    PolicyContext {
        owners,
        client_unique_name: None,
        router: None,
        backend: None,
    }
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

#[test]
fn access_requires_the_current_owner_process_id_and_exact_rules_stay_independent() {
    let service = "org.example.Worker-42-0007";
    let owners = owners_with_process_id(service, ":1.9", 42);
    let wrong_owner = owners_with_process_id(service, ":1.9", 41);
    let mut policy = Policy::new(false);
    policy.add_access(
        AccessLevel::Talk,
        NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap(),
    );

    assert_eq!(
        policy.level_for(service, context(&owners)),
        Some(AccessLevel::Talk)
    );
    assert_eq!(policy.level_for(service, context(&wrong_owner)), None);
    assert_eq!(
        policy.level_for(service, context(&OwnerTracker::new(8).unwrap())),
        None
    );

    let mut exact_policy = Policy::new(false);
    exact_policy.add_access(
        AccessLevel::Talk,
        NamePattern::new(NamePatternKind::Exact, service).unwrap(),
    );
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
    let mut policy = Policy::new(false);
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
    let mut policy = Policy::new(false);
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
    let mut policy = Policy::new(false);
    policy.add_access(
        AccessLevel::Talk,
        NamePattern::new(NamePatternKind::PidId, "org.public.Worker").unwrap(),
    );
    let host_context = PolicyContext {
        owners: &owners,
        client_unique_name: None,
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
