mod message;
mod pid_policy;
mod policy;
mod session;
mod validation;

pub use message::{BroadcastRule, BusManagementCall, MessageRule};
pub use policy::Policy;
pub use session::SessionPolicyState;
pub use validation::{AccessLevel, ManagementDecision};

use crate::{OwnerTracker, Router};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidInterface,
    InvalidMember,
    InvalidLegacyRule,
    InvalidPeerName,
    UniqueNameCannotBeOwned,
    DuplicateArgumentIndex,
    InvalidReturnSignature,
}

#[derive(Clone, Copy)]
pub struct PolicyContext<'a> {
    pub owners: &'a OwnerTracker,
    pub client_unique_name: Option<&'a str>,
    pub client_host_process_id: Option<u32>,
    pub client_namespace_process_id: Option<u32>,
    pub router: Option<&'a Router>,
    pub backend: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use dbus_wire::{ByteOrder, Frame, MatchMessage, MatchRule, MessageBuilder, MessageKind};

    use crate::{
        AccessLevel, BroadcastRule, MessageRule, NameOwnerChange, NamePattern, NamePatternKind,
        OwnerTracker, PathPattern, PathPatternKind, Policy, PolicyContext, PolicyError,
        PolicyNameSelector, SessionPolicyState,
    };

    const TEST_BUS_NAME: &str = "org.freedesktop.DBus";

    fn context<'a>(owners: &'a OwnerTracker) -> PolicyContext<'a> {
        PolicyContext {
            owners,
            client_unique_name: None,
            client_host_process_id: None,
            client_namespace_process_id: None,
            router: None,
            backend: None,
        }
    }

    fn context_for_client<'a>(owners: &'a OwnerTracker) -> PolicyContext<'a> {
        PolicyContext {
            client_unique_name: Some(":1.10"),
            ..context(owners)
        }
    }

    #[test]
    fn rejects_interface_and_member_names_over_255_bytes() {
        let name = NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap();
        let maximum_interface = format!("org.{}", "a".repeat(251));
        let maximum_member = "m".repeat(255);
        assert!(
            MessageRule::new(
                name.clone(),
                None,
                Some(maximum_interface),
                Some(maximum_member),
            )
            .is_ok()
        );

        let long_interface = format!("org.{}", "a".repeat(252));
        let long_member = "m".repeat(256);
        assert!(MessageRule::new(name.clone(), None, Some(long_interface.clone()), None).is_err());
        assert!(MessageRule::new(name.clone(), None, None, Some(long_member.clone())).is_err());
        assert!(
            MessageRule::parse_legacy(name.clone(), &format!("{long_interface}.Method")).is_err()
        );
        assert!(MessageRule::parse_legacy(name, &format!("org.example.{long_member}")).is_err());
    }

    #[test]
    fn bus_peer_calls_and_broadcast_signals_need_explicit_talk_access() {
        let owners = OwnerTracker::new(8).unwrap();
        let call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus.Peer")
                .member("Ping")
                .destination(TEST_BUS_NAME)
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 2, ByteOrder::Little)
                .path("/org/example/Signal")
                .interface("org.example.Signal")
                .member("Changed")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let mut policy = Policy::new();
        assert!(!policy.allows_call(TEST_BUS_NAME, call.header(), context(&owners)));
        assert!(!policy.allows_client_signal(signal.header(), context(&owners)));
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, TEST_BUS_NAME).unwrap(),
            )
            .unwrap();
        assert!(policy.allows_call(TEST_BUS_NAME, call.header(), context(&owners)));
        assert!(policy.allows_client_signal(signal.header(), context(&owners)));
    }

    #[test]
    fn access_for_one_owned_name_does_not_spread_to_its_siblings() {
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from("org.example.A"), String::from(":1.42")),
                (String::from("org.example.B"), String::from(":1.42")),
                (String::from(":1.42"), String::from(":1.42")),
            ])
            .unwrap();
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.A").unwrap(),
            )
            .unwrap();

        assert_eq!(
            policy.level_for("org.example.A", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(policy.level_for("org.example.B", context(&owners)), None);
        assert_eq!(
            policy.level_for(":1.42", context(&owners)),
            Some(AccessLevel::Talk)
        );
    }

    #[test]
    fn call_and_broadcast_rules_make_names_visible_without_widening_message_access() {
        let owners = OwnerTracker::new(8).unwrap();
        let call_name = NamePattern::new(NamePatternKind::Exact, "org.example.Call").unwrap();
        let broadcast_name =
            NamePattern::new(NamePatternKind::Exact, "org.example.Broadcast").unwrap();
        let mut policy = Policy::new();
        policy.add_call_rule(
            MessageRule::new(
                call_name,
                None,
                Some(String::from("org.example.Call")),
                Some(String::from("Allowed")),
            )
            .unwrap(),
        );
        policy.add_broadcast_rule(BroadcastRule::new(
            MessageRule::new(
                broadcast_name,
                None,
                Some(String::from("org.example.Events")),
                Some(String::from("Changed")),
            )
            .unwrap(),
        ));

        assert_eq!(
            policy.level_for("org.example.Call", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(
            policy.level_for("org.example.Broadcast", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(
            policy.filter_names(
                [
                    "org.example.Call",
                    "org.example.Broadcast",
                    "org.example.Hidden"
                ],
                context(&owners),
            ),
            vec![
                String::from("org.example.Call"),
                String::from("org.example.Broadcast")
            ]
        );

        let unrelated_call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .path("/org/example/Call")
                .interface("org.example.Call")
                .member("Denied")
                .destination("org.example.Call")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(!policy.allows_call(
            "org.example.Call",
            unrelated_call.header(),
            context(&owners)
        ));
        let matching_call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 3, ByteOrder::Little)
                .path("/org/example/Call")
                .interface("org.example.Call")
                .member("Allowed")
                .destination("org.example.Call")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(policy.allows_call("org.example.Call", matching_call.header(), context(&owners)));

        let unrelated_signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 2, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.OtherEvents")
                .member("Changed")
                .sender("org.example.Broadcast")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let mut session = SessionPolicyState::default();
        assert!(session.register_subscription(MatchRule::parse("").unwrap()));
        assert!(!policy.allows_broadcast_signal(
            MatchMessage {
                header: unrelated_signal.header(),
                arguments: &[],
            },
            &session,
            context(&owners),
        ));
        let matching_signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 4, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Changed")
                .sender("org.example.Broadcast")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(policy.allows_broadcast_signal(
            MatchMessage {
                header: matching_signal.header(),
                arguments: &[],
            },
            &session,
            context(&owners),
        ));
    }

    #[test]
    fn unique_see_and_talk_access_apply_before_peer_observation() {
        let owners = OwnerTracker::new(8).unwrap();
        let client_context = context_for_client(&owners);
        let method = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 5, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Callback")
                .sender(":1.42")
                .destination(":1.10")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 6, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Changed")
                .sender(":1.42")
                .destination(":1.10")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let session = SessionPolicyState::default();
        let mut see_policy = Policy::new();
        see_policy
            .add_access(AccessLevel::See, PolicyNameSelector::Unique)
            .unwrap();

        assert!(!session.knows_peer(":1.42"));
        assert_eq!(
            see_policy.level_for_session(":1.42", client_context, &session),
            Some(AccessLevel::See)
        );
        assert!(!see_policy.allows_backend_method_call(method.header(), client_context, &session));
        assert!(!see_policy.allows_backend_unicast_signal(
            signal.header(),
            client_context,
            &session,
        ));

        let mut talk_policy = Policy::new();
        talk_policy
            .add_access(AccessLevel::Talk, PolicyNameSelector::Unique)
            .unwrap();
        assert!(!session.knows_peer(":1.42"));
        assert_eq!(
            talk_policy.level_for_session(":1.42", client_context, &session),
            Some(AccessLevel::Talk)
        );
        assert!(talk_policy.allows_backend_method_call(method.header(), client_context, &session));
        assert!(talk_policy.allows_backend_unicast_signal(
            signal.header(),
            client_context,
            &session,
        ));
        assert!(!session.knows_peer(":1.42"));
    }

    #[test]
    fn backend_unicast_requires_current_client_ownership_and_sender_talk() {
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (
                    String::from("org.example.ClientService"),
                    String::from(":1.10"),
                ),
                (
                    String::from("org.example.OtherService"),
                    String::from(":1.11"),
                ),
            ])
            .unwrap();
        let session = SessionPolicyState::default();
        let method_for = |destination: &str, sender: &str| {
            Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, 40, ByteOrder::Little)
                    .path("/org/example/Service")
                    .interface("org.example.Service")
                    .member("Callback")
                    .sender(sender)
                    .destination(destination)
                    .build()
                    .unwrap(),
                1024,
            )
            .unwrap()
        };
        let signal_for = |destination: &str, sender: &str| {
            Frame::parse(
                MessageBuilder::new(MessageKind::Signal, 41, ByteOrder::Little)
                    .path("/org/example/Events")
                    .interface("org.example.Events")
                    .member("Changed")
                    .sender(sender)
                    .destination(destination)
                    .build()
                    .unwrap(),
                1024,
            )
            .unwrap()
        };
        let mut talk_policy = Policy::new();
        talk_policy
            .add_access(AccessLevel::Talk, PolicyNameSelector::Unique)
            .unwrap();
        let client_context = context_for_client(&owners);
        let unique_method = method_for(":1.10", ":1.42");
        let unique_signal = signal_for(":1.10", ":1.42");
        let owned_method = method_for("org.example.ClientService", ":1.42");
        let owned_signal = signal_for("org.example.ClientService", ":1.42");
        assert!(talk_policy.allows_backend_method_call(
            unique_method.header(),
            client_context,
            &session,
        ));
        assert!(talk_policy.allows_backend_unicast_signal(
            unique_signal.header(),
            client_context,
            &session,
        ));
        assert!(talk_policy.allows_backend_method_call(
            owned_method.header(),
            client_context,
            &session,
        ));
        assert!(talk_policy.allows_backend_unicast_signal(
            owned_signal.header(),
            client_context,
            &session,
        ));

        let other_method = method_for("org.example.OtherService", ":1.42");
        let other_signal = signal_for("org.example.OtherService", ":1.42");
        let unknown_method = method_for("org.example.UnknownService", ":1.42");
        let unknown_signal = signal_for("org.example.UnknownService", ":1.42");
        assert!(!talk_policy.allows_backend_method_call(
            other_method.header(),
            client_context,
            &session,
        ));
        assert!(!talk_policy.allows_backend_unicast_signal(
            other_signal.header(),
            client_context,
            &session,
        ));
        assert!(!talk_policy.allows_backend_method_call(
            unknown_method.header(),
            client_context,
            &session,
        ));
        assert!(!talk_policy.allows_backend_unicast_signal(
            unknown_signal.header(),
            client_context,
            &session,
        ));

        let without_client = context(&owners);
        assert!(!talk_policy.allows_backend_method_call(
            owned_method.header(),
            without_client,
            &session,
        ));
        assert!(!talk_policy.allows_backend_unicast_signal(
            owned_signal.header(),
            without_client,
            &session,
        ));

        let mut see_policy = Policy::new();
        see_policy
            .add_access(AccessLevel::See, PolicyNameSelector::Unique)
            .unwrap();
        assert!(!see_policy.allows_backend_method_call(
            owned_method.header(),
            client_context,
            &session,
        ));
        assert!(!see_policy.allows_backend_unicast_signal(
            owned_signal.header(),
            client_context,
            &session,
        ));

        let mut own_target_policy = Policy::new();
        own_target_policy
            .add_access(
                AccessLevel::Own,
                NamePattern::new(NamePatternKind::Exact, "org.example.ClientService").unwrap(),
            )
            .unwrap();
        own_target_policy
            .add_access(
                AccessLevel::Own,
                NamePattern::new(NamePatternKind::Exact, "org.example.OtherService").unwrap(),
            )
            .unwrap();
        assert!(!own_target_policy.allows_backend_method_call(
            owned_method.header(),
            client_context,
            &session,
        ));
        assert!(!own_target_policy.allows_backend_unicast_signal(
            owned_signal.header(),
            client_context,
            &session,
        ));
        assert!(!own_target_policy.allows_backend_method_call(
            other_method.header(),
            client_context,
            &session,
        ));
        assert!(!own_target_policy.allows_backend_unicast_signal(
            other_signal.header(),
            client_context,
            &session,
        ));

        let mut own_sender_policy = Policy::new();
        own_sender_policy
            .add_access(
                AccessLevel::Own,
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
            )
            .unwrap();
        let own_sender_method = method_for("org.example.ClientService", "org.example.Service");
        let own_sender_signal = signal_for("org.example.ClientService", "org.example.Service");
        assert!(own_sender_policy.allows_backend_method_call(
            own_sender_method.header(),
            client_context,
            &session,
        ));
        assert!(own_sender_policy.allows_backend_unicast_signal(
            own_sender_signal.header(),
            client_context,
            &session,
        ));
        let own_sender_unique_method = method_for(":1.10", "org.example.Service");
        let own_sender_unique_signal = signal_for(":1.10", "org.example.Service");
        assert!(own_sender_policy.allows_backend_method_call(
            own_sender_unique_method.header(),
            client_context,
            &session,
        ));
        assert!(own_sender_policy.allows_backend_unicast_signal(
            own_sender_unique_signal.header(),
            client_context,
            &session,
        ));
        assert!(!own_sender_policy.allows_backend_method_call(
            other_method.header(),
            client_context,
            &session,
        ));
        assert!(!own_sender_policy.allows_backend_unicast_signal(
            other_signal.header(),
            client_context,
            &session,
        ));

        owners
            .apply_change(NameOwnerChange::new(
                "org.example.ClientService",
                Some(String::from(":1.10")),
                Some(String::from(":1.11")),
            ))
            .unwrap();
        assert!(!talk_policy.allows_backend_method_call(
            owned_method.header(),
            context_for_client(&owners),
            &session,
        ));
        assert!(!talk_policy.allows_backend_unicast_signal(
            owned_signal.header(),
            context_for_client(&owners),
            &session,
        ));
        assert!(talk_policy.allows_backend_method_call(
            unique_method.header(),
            context_for_client(&owners),
            &session,
        ));
        assert!(talk_policy.allows_backend_unicast_signal(
            unique_signal.header(),
            context_for_client(&owners),
            &session,
        ));
    }

    #[test]
    fn unique_broadcast_rules_keep_field_and_subscription_checks() {
        let owners = OwnerTracker::new(8).unwrap();
        let context = context(&owners);
        let mut policy = Policy::new();
        policy.add_broadcast_rule(BroadcastRule::new(
            MessageRule::new(
                PolicyNameSelector::Unique,
                Some(PathPattern::new(PathPatternKind::Exact, "/org/example/Events").unwrap()),
                Some(String::from("org.example.Events")),
                Some(String::from("Changed")),
            )
            .unwrap(),
        ));
        let matching = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 7, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Changed")
                .sender(":1.42")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let wrong_member = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 8, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Other")
                .sender(":1.42")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let message = |header| MatchMessage {
            header,
            arguments: &[],
        };
        let mut session = SessionPolicyState::default();

        assert!(!policy.allows_broadcast_signal(message(matching.header()), &session, context));
        assert!(
            session.register_subscription(
                MatchRule::parse("type='signal',interface='org.example.Events',member='Changed'")
                    .unwrap()
            )
        );
        assert!(policy.allows_broadcast_signal(message(matching.header()), &session, context));
        assert!(!policy.allows_broadcast_signal(message(wrong_member.header()), &session, context));
    }

    #[test]
    fn unique_names_cannot_receive_own_access() {
        let mut policy = Policy::new();

        assert_eq!(
            policy.add_access(AccessLevel::Own, PolicyNameSelector::Unique),
            Err(PolicyError::UniqueNameCannotBeOwned)
        );
    }

    #[test]
    fn unique_call_rule_does_not_authorize_backend_initiated_calls() {
        let owners = OwnerTracker::new(8).unwrap();
        let context = context(&owners);
        let mut policy = Policy::new();
        policy
            .add_call_rule(MessageRule::new(PolicyNameSelector::Unique, None, None, None).unwrap());
        let outgoing = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 9, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Ping")
                .destination(":1.42")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let incoming = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 10, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Callback")
                .sender(":1.42")
                .destination(":1.10")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let session = SessionPolicyState::default();

        assert!(policy.allows_call(":1.42", outgoing.header(), context));
        assert!(!policy.allows_backend_method_call(incoming.header(), context, &session));
    }

    #[test]
    fn session_match_rule_reservations_are_bounded() {
        let mut session = SessionPolicyState::default();
        let rule = MatchRule::parse("type='signal'").unwrap();

        for _ in 0..512 {
            assert!(session.reserve_subscription());
        }
        assert!(!session.reserve_subscription());

        for _ in 0..512 {
            session.cancel_subscription_reservation();
        }
        for _ in 0..512 {
            assert!(session.register_subscription(rule.clone()));
        }
        assert!(!session.register_subscription(rule.clone()));

        let mut mixed = SessionPolicyState::default();
        for _ in 0..510 {
            assert!(mixed.register_subscription(rule.clone()));
        }
        assert!(mixed.reserve_subscription());
        assert!(mixed.reserve_subscription());
        mixed.cancel_subscription_reservation();
        assert!(mixed.register_subscription(rule.clone()));
        assert!(!mixed.reserve_subscription());
        assert!(mixed.register_reserved_subscription(rule));
        assert_eq!(mixed.subscription_count(), 512);
    }

    #[test]
    fn disconnected_peer_visibility_can_be_forgotten() {
        let mut session = SessionPolicyState::default();
        session.observe_peer(":1.42").unwrap();
        assert!(session.knows_peer(":1.42"));

        session.forget_peer(":1.42");

        assert!(!session.knows_peer(":1.42"));
    }
}
